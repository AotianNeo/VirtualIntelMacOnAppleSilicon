#import "VIMLocalization.h"
#import "VIMRefreshPreview.h"
#import "VIMGuestFamilies.h"
#import "VIMWindowsTools.h"
#import "VIMVirtIOGPUDrivers.h"
#import <CommonCrypto/CommonDigest.h>
#import "VIMSession.h"
#import "VIMDebugServer.h"
#import "VIMSymbolImages.h"
#import "VIMToolbarAppearance.h"
#import "VIMDeviceToolbarControl.h"
#import "AppDelegate.h"
#import "VIMMachine.h"
#import "VIMMachineCollections.h"
#import "VIMMetalView.h"
#import "VIMDisplayConnection.h"
#import "VIMQMPConnection.h"
#import "VIMGuestAgent.h"
#import "VIMCPUBackend.h"
#import "VIMGuestProductImage.h"
#import "VIMGuestPreparation.h"
#import "VIMDiagnosticSession.h"
#import "VIMMojaveOpenGLSelection.h"
#import "VIMSMBService.h"
#import "VIMHostUSB.h"
#import "VIMUSBClient.h"
#import "VIMLibraryLocation.h"
#import "VIMGuestInstallation.h"
#import "VIMInstallerAssembly.h"
#import "VIMGuestBootPolicy.h"
#import "VIMGuestProgress.h"
#import "VIMHostSupport.h"
#import "VIMOpenGLRestartEvidence.h"
#import "VIMMachineSettings.h"
#import "VIMPerformanceMonitorController.h"
#import "VIMD3DMetalManager.h"
#import "VIMGuestDiskScanner.h"
#import "VIMDiskMaintenance.h"
#import "VIMPlayButton.h"
#import "VIMAlerts.h"
#import "VIMDiscImage.h"
#import "VIMHostAudio.h"
#import "VIMNetworkDefaults.h"
#import "VIMNetworkClient.h"
#import "VIMClipboardBridge.h"
#import "VIMPrecisionTouchpad.h"
#import "VIMWindowGeometry.h"
#import "VIMVMwareToolsController.h"
#import "VIMWin11Unattend.h"
#import "VIMXPUnattend.h"
#import "../compat/VIMForceTermination.h"
#import "../compat/VIMTigerSoftwareUpdatePolicy.h"
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import <QuartzCore/QuartzCore.h>
#import <AVFoundation/AVFoundation.h>
#include <unistd.h>
#include <sys/sysctl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <signal.h>
#import "VIMResearchInput.h"
#import "VIMAutomaticSetup.h"
#import "VIMModernSetup.h"
#import "VIMOpenGLSetup.h"
#import "VIMOSNaming.h"
#import "VIMInstallerCatalog.h"
#import "VIMImageSlots.h"
#import "VIMLegacyTabletPolicy.h"
#import "VIMFirmwareBoot.h"
#import "VIMKeyboardLayout.h"
#import "VIMGuestArtwork.h"
#import "VIMFeatureFlags.h"
#import "VIMSnapshotWindow.h"
#import "VIMSnapshotManager.h"
#import "VIMLibraryViewController.h"
#import <libproc.h>
#import "VIMWindowsUpdateCatalog.h"
#import "VIMSharedFolderServer.h"
#import "VIMWindowsGuestAgent.h"
#import "VIMWindowsArchProbe.h"
#import "VIMExpressInstallState.h"
#import "VIMExpressOverlayView.h"
#import "VIMUpdateChecker.h"
#import "VIMD3DMetalSetupWindow.h"
#import <ImageIO/ImageIO.h>
#include <mach/mach_time.h>
#import "VIMWindowsProfiles.h"

static NSMutableDictionary<NSString *,VIMSession *> *sessions;
NSNotificationName const VIMSharingStateInvalidated = @"VIMSharingStateInvalidated";
static NSMutableDictionary<NSString *,NSUUID *> *pendingRosettaStarts;
static NSMutableDictionary<NSString *,VIMPerformanceMonitorController *> *performanceMonitors;

static NSString *const VIMSessionApplyModernHTTPSNotification=@"VIMSessionApplyModernHTTPS";

static VIMWindowsKeyboardMapping VIMWindowsKeyboardMappingFromConfig(NSDictionary *config) {
    NSString *value=[config[@"WindowsKeyboardMapping"] isKindOfClass:NSString.class]?config[@"WindowsKeyboardMapping"]:nil;
    if([value isEqual:@"swap"])return VIMWindowsKeyboardMappingSwapCommandControl;
    if([value isEqual:@"command-to-control"])return VIMWindowsKeyboardMappingCommandToControl;
    return VIMWindowsKeyboardMappingDefault;
}

static NSString *VIMFormatByteCount(uint64_t bytes) {
    return [NSByteCountFormatter stringFromByteCount:(long long)bytes countStyle:NSByteCountFormatterCountStyleFile];
}

static BOOL VIMGuestOSRequiresLegacyModernHTTPS(NSString *_Nullable guestOSVersion,
                                                NSString *_Nullable guestOSName,
                                                NSString *_Nullable machineGuest,
                                                NSDictionary *_Nullable machineConfig) {
    if(guestOSVersion.length>0) {
        VIMWindowsNTVersion parsed={0,0,0,0};
        BOOL hasBuild=NO;
        if(VIMWindowsParseNTVersionString(guestOSVersion,machineGuest,nil,&parsed,&hasBuild)) {
            if(hasBuild) {
                return parsed.major==6&&parsed.build>=VIMWindowsBuildVistaRTM&&parsed.build<=VIMWindowsBuildWin7SP1;
            }
            return parsed.major==6&&(parsed.minor==0||parsed.minor==1)&&![machineGuest isEqual:@"longhorn"];
        }
    }
    if(guestOSName.length>0) {
        if([guestOSName localizedCaseInsensitiveContainsString:@"Windows 10"]||
           [guestOSName localizedCaseInsensitiveContainsString:@"Windows 11"]) return NO;
    }
    return VIMWindowsCapabilitiesForConfiguration(machineGuest,machineConfig).requiresLegacyModernHTTPS;
}

static NSString *VIMLocalizedScalerDisplayName(NSString *_Nullable scalerKey) {
    if([scalerKey isEqualToString:@"metalfx"]) return VIMLocalized(@"session.perf.scaler.metalfx", @"MetalFX");
    if([scalerKey isEqualToString:@"fsr1"]) return VIMLocalized(@"session.perf.scaler.fsr1", @"FSR 1.0");
    if([scalerKey isEqualToString:@"nearest"]) return VIMLocalized(@"session.perf.scaler.nearest", @"Nearest");
    return VIMLocalized(@"session.perf.scaler.linear", @"Linear");
}

static BOOL VIMSampleProcessTreeCPUAndFootprint(pid_t rootPid, uint64_t *outCPUNanos, uint64_t *outFootprintBytes) {
    if(rootPid<=0)return NO;
    static mach_timebase_info_data_t tb;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        mach_timebase_info(&tb);
        if(tb.denom==0){tb.numer=1;tb.denom=1;}
    });
    // QEMU starts a virgl_render_server master which forks the render workers.
    // Use the sample list as a bounded breadth-first queue, root included.
    enum { maxProcesses=64 };
    pid_t pids[maxProcesses]={rootPid};
    int pidCount=1;
    pid_t children[maxProcesses-1];
    for(int parent=0;parent<pidCount&&pidCount<maxProcesses;parent++) {
        // proc_listchildpids takes a byte capacity but returns a PID count.
        int count=proc_listchildpids(pids[parent],children,(int)sizeof(children));
        if(count<=0)continue;
        if(count>maxProcesses-1)count=maxProcesses-1;
        for(int i=0;i<count&&pidCount<maxProcesses;i++) {
            pid_t child=children[i];
            if(child<=0)continue;
            // Process relationships can change between enumeration calls.
            int j=0;
            while(j<pidCount&&pids[j]!=child)j++;
            if(j==pidCount)pids[pidCount++]=child;
        }
    }
    uint64_t totalNanos=0;
    uint64_t totalFootprint=0;
    BOOL anyOK=NO;
    for(int i=0;i<pidCount;i++) {
        struct proc_taskinfo info;
        if(proc_pidinfo(pids[i], PROC_PIDTASKINFO, 0, &info, (int)sizeof(info))==(int)sizeof(info)) {
            anyOK=YES;
            uint64_t ticks=info.pti_total_user+info.pti_total_system;
            uint64_t nanos=(uint64_t)(((unsigned __int128)ticks*(unsigned __int128)tb.numer)/(unsigned __int128)tb.denom);
            totalNanos+=nanos;
            struct rusage_info_v4 ru;
            if(proc_pid_rusage(pids[i], RUSAGE_INFO_V4, (rusage_info_t *)&ru)==0) {
                totalFootprint+=ru.ri_phys_footprint;
            } else {
                totalFootprint+=info.pti_resident_size;
            }
        }
    }
    if(!anyOK)return NO;
    if(outCPUNanos)*outCPUNanos=totalNanos;
    if(outFootprintBytes)*outFootprintBytes=totalFootprint;
    return YES;
}

@interface VIMSessionBannerItem : NSObject
@property(nonatomic,copy) NSString *bannerID;
@property(nonatomic) NSInteger priority;
@property(nonatomic,copy) NSString *icon;
@property(nonatomic,copy) NSString *title;
@property(nonatomic,copy) NSString *detail;
@property(nonatomic,copy,nullable) NSString *primaryTitle;
@property(nonatomic,copy,nullable) dispatch_block_t primaryBlock;
@property(nonatomic,copy,nullable) NSString *secondaryTitle;
@property(nonatomic,copy,nullable) dispatch_block_t secondaryBlock;
@property(nonatomic,copy,nullable) dispatch_block_t dismissBlock;
@end
@implementation VIMSessionBannerItem
@end

@interface VIMSessionBannerAccessoryController : NSTitlebarAccessoryViewController
@property(nonatomic,strong) VIMSessionBannerItem *item;
@property(nonatomic,copy,nullable) dispatch_block_t onPrimary;
@property(nonatomic,copy,nullable) dispatch_block_t onSecondary;
@property(nonatomic,copy,nullable) dispatch_block_t onDismiss;
- (instancetype)initWithBannerItem:(VIMSessionBannerItem *)item;
@end
@implementation VIMSessionBannerAccessoryController
- (instancetype)initWithBannerItem:(VIMSessionBannerItem *)item {
    if((self=[super init])) {
        _item=item;
        self.layoutAttribute=NSLayoutAttributeBottom;
        self.fullScreenMinHeight=0;
    }
    return self;
}
- (void)loadView {
    NSView *root=[[NSView alloc] initWithFrame:NSMakeRect(0,0,640,40)];
    root.autoresizingMask=NSViewWidthSizable;

    NSImage *symbol=[NSImage imageWithSystemSymbolName:self.item.icon?:@"info.circle" accessibilityDescription:nil];
    NSImageSymbolConfiguration *iconCfg=[NSImageSymbolConfiguration configurationWithPointSize:13.5 weight:NSFontWeightMedium];
    NSImageView *iconView=[NSImageView imageViewWithImage:[symbol imageWithSymbolConfiguration:iconCfg]?:symbol];
    iconView.contentTintColor=NSColor.controlAccentColor;
    iconView.translatesAutoresizingMaskIntoConstraints=NO;
    [iconView setContentHuggingPriority:NSLayoutPriorityRequired forOrientation:NSLayoutConstraintOrientationHorizontal];
    [iconView setContentCompressionResistancePriority:NSLayoutPriorityRequired forOrientation:NSLayoutConstraintOrientationHorizontal];

    NSTextField *titleField=[NSTextField labelWithString:self.item.title?:@""];
    titleField.font=[NSFont systemFontOfSize:12.5 weight:NSFontWeightSemibold];
    titleField.textColor=NSColor.labelColor;
    titleField.lineBreakMode=NSLineBreakByTruncatingTail;
    titleField.usesSingleLineMode=YES;
    [titleField setContentHuggingPriority:NSLayoutPriorityDefaultHigh forOrientation:NSLayoutConstraintOrientationHorizontal];
    [titleField setContentCompressionResistancePriority:NSLayoutPriorityDefaultHigh forOrientation:NSLayoutConstraintOrientationHorizontal];

    NSTextField *detailField=[NSTextField labelWithString:self.item.detail?:@""];
    detailField.font=[NSFont systemFontOfSize:12.0 weight:NSFontWeightRegular];
    detailField.textColor=NSColor.secondaryLabelColor;
    detailField.lineBreakMode=NSLineBreakByTruncatingTail;
    detailField.usesSingleLineMode=YES;
    detailField.toolTip=self.item.detail;
    [detailField setContentHuggingPriority:NSLayoutPriorityDefaultLow forOrientation:NSLayoutConstraintOrientationHorizontal];
    [detailField setContentCompressionResistancePriority:NSLayoutPriorityDefaultLow forOrientation:NSLayoutConstraintOrientationHorizontal];

    NSView *spacer=[NSView new];
    [spacer setContentHuggingPriority:1 forOrientation:NSLayoutConstraintOrientationHorizontal];
    [spacer setContentCompressionResistancePriority:1 forOrientation:NSLayoutConstraintOrientationHorizontal];

    NSMutableArray<NSView *> *items=[NSMutableArray arrayWithObjects:iconView,titleField,detailField,spacer,nil];

    if(self.item.secondaryTitle.length) {
        NSButton *sec=[NSButton buttonWithTitle:self.item.secondaryTitle target:self action:@selector(handleSecondary:)];
        sec.controlSize=NSControlSizeSmall;
        sec.bezelStyle=NSBezelStyleRounded;
        [sec setContentHuggingPriority:NSLayoutPriorityRequired forOrientation:NSLayoutConstraintOrientationHorizontal];
        [sec setContentCompressionResistancePriority:NSLayoutPriorityRequired forOrientation:NSLayoutConstraintOrientationHorizontal];
        [items addObject:sec];
    }
    if(self.item.primaryTitle.length) {
        NSButton *pri=[NSButton buttonWithTitle:self.item.primaryTitle target:self action:@selector(handlePrimary:)];
        pri.controlSize=NSControlSizeSmall;
        pri.bezelStyle=NSBezelStyleRounded;
        pri.bezelColor=NSColor.controlAccentColor;
        [pri setContentHuggingPriority:NSLayoutPriorityRequired forOrientation:NSLayoutConstraintOrientationHorizontal];
        [pri setContentCompressionResistancePriority:NSLayoutPriorityRequired forOrientation:NSLayoutConstraintOrientationHorizontal];
        [items addObject:pri];
    }

    NSImage *closeSym=[NSImage imageWithSystemSymbolName:@"xmark" accessibilityDescription:VIMLocalized(@"session.banner.dismiss", @"Dismiss")];
    NSImageSymbolConfiguration *closeCfg=[NSImageSymbolConfiguration configurationWithPointSize:11.0 weight:NSFontWeightMedium];
    NSButton *closeBtn=[NSButton buttonWithImage:[closeSym imageWithSymbolConfiguration:closeCfg]?:closeSym target:self action:@selector(handleDismiss:)];
    closeBtn.bordered=NO;
    closeBtn.contentTintColor=NSColor.secondaryLabelColor;
    closeBtn.toolTip=VIMLocalized(@"session.banner.dismiss", @"Dismiss");
    [closeBtn setAccessibilityLabel:VIMLocalized(@"session.banner.dismiss", @"Dismiss")];
    closeBtn.translatesAutoresizingMaskIntoConstraints=NO;
    [closeBtn setContentHuggingPriority:NSLayoutPriorityRequired forOrientation:NSLayoutConstraintOrientationHorizontal];
    [closeBtn setContentCompressionResistancePriority:NSLayoutPriorityRequired forOrientation:NSLayoutConstraintOrientationHorizontal];
    [items addObject:closeBtn];

    NSStackView *row=[NSStackView stackViewWithViews:items];
    row.orientation=NSUserInterfaceLayoutOrientationHorizontal;
    row.alignment=NSLayoutAttributeCenterY;
    row.spacing=8;
    row.translatesAutoresizingMaskIntoConstraints=NO;
    [root addSubview:row];

    NSBox *separator=[NSBox new];
    separator.boxType=NSBoxSeparator;
    separator.translatesAutoresizingMaskIntoConstraints=NO;
    [root addSubview:separator];

    [NSLayoutConstraint activateConstraints:@[
        [row.leadingAnchor constraintEqualToAnchor:root.leadingAnchor constant:14],
        [row.trailingAnchor constraintEqualToAnchor:root.trailingAnchor constant:-12],
        [row.centerYAnchor constraintEqualToAnchor:root.centerYAnchor constant:-0.5],
        [iconView.widthAnchor constraintEqualToConstant:16],
        [iconView.heightAnchor constraintEqualToConstant:16],
        [closeBtn.widthAnchor constraintEqualToConstant:20],
        [closeBtn.heightAnchor constraintEqualToConstant:20],
        [separator.leadingAnchor constraintEqualToAnchor:root.leadingAnchor],
        [separator.trailingAnchor constraintEqualToAnchor:root.trailingAnchor],
        [separator.bottomAnchor constraintEqualToAnchor:root.bottomAnchor],
        [separator.heightAnchor constraintEqualToConstant:1],
    ]];
    self.view=root;
}
- (void)handlePrimary:(id)sender {
    (void)sender;
    dispatch_block_t h=self.onPrimary;
    if(h)h();
}
- (void)handleSecondary:(id)sender {
    (void)sender;
    dispatch_block_t h=self.onSecondary?:self.onDismiss;
    if(h)h();
}
- (void)handleDismiss:(id)sender {
    (void)sender;
    dispatch_block_t h=self.onDismiss;
    if(h)h();
}
@end

@interface VIMHUDCardView : NSView
@end
@implementation VIMHUDCardView
- (instancetype)initWithFrame:(NSRect)frame {
    if((self=[super initWithFrame:frame])) {
        self.wantsLayer=YES;
        self.layerContentsRedrawPolicy=NSViewLayerContentsRedrawOnSetNeedsDisplay;
    }
    return self;
}
- (BOOL)wantsUpdateLayer { return YES; }
- (void)updateLayer {
    self.layer.cornerRadius=10.0;
    self.layer.masksToBounds=YES;
    self.layer.backgroundColor=[NSColor.quaternaryLabelColor colorWithAlphaComponent:0.20].CGColor;
    self.layer.borderWidth=0.5;
    self.layer.borderColor=[NSColor.separatorColor colorWithAlphaComponent:0.28].CGColor;
}
- (void)viewDidChangeEffectiveAppearance {
    [super viewDidChangeEffectiveAppearance];
    self.needsDisplay=YES;
}
@end

@interface VIMPerfPillView : NSView
@property(nonatomic,strong) NSColor *pillTintColor;
@property(nonatomic) CGFloat pillAlpha;
@property(nonatomic) CGFloat cornerRadius;
@end
@implementation VIMPerfPillView
- (instancetype)initWithFrame:(NSRect)frame {
    if((self=[super initWithFrame:frame])) {
        self.wantsLayer=YES;
        self.layerContentsRedrawPolicy=NSViewLayerContentsRedrawOnSetNeedsDisplay;
        _pillTintColor=NSColor.secondaryLabelColor;
        _pillAlpha=0.14;
        _cornerRadius=9.0;
    }
    return self;
}
- (void)setPillTintColor:(NSColor *)pillTintColor {
    _pillTintColor=pillTintColor?:NSColor.secondaryLabelColor;
    self.needsDisplay=YES;
}
- (BOOL)wantsUpdateLayer { return YES; }
- (void)updateLayer {
    self.layer.cornerRadius=self.cornerRadius;
    self.layer.masksToBounds=YES;
    self.layer.backgroundColor=[self.pillTintColor colorWithAlphaComponent:self.pillAlpha].CGColor;
}
- (void)viewDidChangeEffectiveAppearance {
    [super viewDidChangeEffectiveAppearance];
    self.needsDisplay=YES;
}
@end

@interface VIMTransferHUDView : NSView
@property(nonatomic,weak) VIMMetalView *displayView;
@property(nonatomic,strong,nullable) NSTrackingArea *hudTrackingArea;
@property(nonatomic,strong) NSImageView *iconView;
@property(nonatomic,strong) NSTextField *titleField;
@property(nonatomic,strong) NSButton *cancelButton;
@property(nonatomic,strong) NSProgressIndicator *progressBar;
@property(nonatomic,strong) NSTextField *bytesField;
@property(nonatomic,strong) NSTextField *speedField;
@end
@implementation VIMTransferHUDView
- (BOOL)acceptsFirstMouse:(NSEvent *)event { (void)event; return YES; }
- (void)mouseDown:(NSEvent *)event { (void)event; }
- (void)mouseUp:(NSEvent *)event { (void)event; }
- (void)rightMouseDown:(NSEvent *)event { (void)event; }
- (void)rightMouseUp:(NSEvent *)event { (void)event; }
- (void)otherMouseDown:(NSEvent *)event { (void)event; }
- (void)otherMouseUp:(NSEvent *)event { (void)event; }
- (void)scrollWheel:(NSEvent *)event { (void)event; }
- (void)restoreHostCursor {
    if(self.displayView)[self.displayView refreshNativeCursor];
    else { [NSCursor unhide]; [NSCursor.arrowCursor set]; }
}
- (void)mouseEntered:(NSEvent *)event { (void)event; [self restoreHostCursor]; }
- (void)mouseMoved:(NSEvent *)event { (void)event; [self restoreHostCursor]; }
- (void)mouseExited:(NSEvent *)event { (void)event; if(self.displayView)[self.displayView refreshNativeCursor]; }
- (void)cursorUpdate:(NSEvent *)event { (void)event; [self restoreHostCursor]; }
- (void)updateTrackingAreas {
    [super updateTrackingAreas];
    if(self.hudTrackingArea)[self removeTrackingArea:self.hudTrackingArea];
    self.hudTrackingArea=[[NSTrackingArea alloc] initWithRect:NSZeroRect
        options:NSTrackingMouseEnteredAndExited|NSTrackingMouseMoved|NSTrackingCursorUpdate|NSTrackingActiveInKeyWindow|NSTrackingInVisibleRect
        owner:self userInfo:nil];
    [self addTrackingArea:self.hudTrackingArea];
}
- (void)layout {
    [super layout];
    CGPathRef shape=CGPathCreateWithRoundedRect(NSRectToCGRect(self.bounds),12,12,NULL);
    self.layer.shadowPath=shape;
    CGPathRelease(shape);
}
@end

@interface VIMSetupNoticeView : NSView
@property(nonatomic,weak) NSButton *closeButton;
@end
@implementation VIMSetupNoticeView
- (NSView *)hitTest:(NSPoint)point {
    // The guest display underneath keeps receiving pointer input. Only the
    // actual dismiss button is interactive, not the material or its text.
    return [self.closeButton hitTest:[self.closeButton.superview convertPoint:point fromView:self.superview]];
}
- (void)layout {
    [super layout];
    CGPathRef shape=CGPathCreateWithRoundedRect(NSRectToCGRect(self.bounds),14,14,NULL);
    self.layer.shadowPath=shape;
    CGPathRelease(shape);
}
@end
// Explicit local opt-in for unattended development; ordinary installs ask.
static BOOL VIMLaunchedInBackground(void) {
    return [NSProcessInfo.processInfo.arguments containsObject:@"--background"];
}
static BOOL VIMSkipsDevelopmentPowerConfirmation(void) {
    return [NSUserDefaults.standardUserDefaults boolForKey:@"VIMSkipPowerConfirmation"]||
        [NSProcessInfo.processInfo.arguments containsObject:@"--development-no-power-confirmation"];
}
static BOOL VIMFileIdentity(NSString *path, uint64_t *outDev, uint64_t *outIno);
typedef NS_ENUM(NSUInteger,VIMBootOperation) {VIMBootStart,VIMBootPrepare,VIMBootInstall,VIMBootRepair};
static BOOL VIMLaunchIdentityChanged(NSError **error) {
    if (error) *error = [NSError errorWithDomain:@"VirtualIntelMac.Machine" code:1 userInfo:@{
        NSLocalizedDescriptionKey:VIMLocalized(@"vimmachine.package-replaced", @"A different virtual machine is now at this location. Reopen the correct machine and try again.")}];
    return NO;
}
static NSString *SessionKey(VIMMachine *machine) {return machine.configuration[@"Identifier"]?:machine.URL.URLByResolvingSymlinksInPath.path;}
static NSString *VIMOptionPath(NSString *path) { return [path stringByReplacingOccurrencesOfString:@"," withString:@",,"]; }
static NSError *VIMSessionError(NSString *message) {
    return [NSError errorWithDomain:@"VirtualIntelMac.Session" code:1 userInfo:@{NSLocalizedDescriptionKey:message}];
}
static BOOL VIMSessionCanStartPackage(NSURL *package,NSError **error) {
    if([VIMDiskMaintenance isMaintainingPackage:package]||[VIMSnapshotManager isBusyForPackage:package]||
       [VIMLibraryViewController isMovingPackageURL:package]) {
        if(error)*error=VIMSessionError(VIMLocalized(@"session.package-busy", @"Wait for disk maintenance, snapshot, or move operations to finish before starting this virtual machine."));
        return NO;
    }
    return YES;
}
static NSMutableDictionary<NSString *,NSMutableSet<NSString *> *> *VIMOccupiedUSBPortsFromArguments(NSArray<NSString *> *arguments) {
    NSMutableDictionary<NSString *,NSMutableSet<NSString *> *> *occupied=[NSMutableDictionary dictionary];
    NSMutableArray<NSString *> *implicitBuses=[NSMutableArray array];
    for(NSUInteger i=0;i+1<arguments.count;i++) {
        if(![arguments[i] isEqual:@"-device"])continue;
        NSString *spec=arguments[i+1];
        NSString *bus=nil,*port=nil;
        for(NSString *token in [spec componentsSeparatedByString:@","]) {
            if([token hasPrefix:@"bus="])bus=[token substringFromIndex:4];
            else if([token hasPrefix:@"port="])port=[token substringFromIndex:5];
        }
        if(![bus isEqual:@"xhci.0"]&&![bus isEqual:@"usb.0"])continue;
        if(port.length) {
            NSString *rootPort=[port componentsSeparatedByString:@"."].firstObject;
            if(rootPort.length) {
                NSMutableSet<NSString *> *set=occupied[bus]?:[NSMutableSet set];
                [set addObject:rootPort];
                occupied[bus]=set;
            }
        } else {
            [implicitBuses addObject:bus];
        }
    }
    for(NSString *bus in implicitBuses) {
        NSUInteger maxPort=[bus isEqual:@"xhci.0"]?8:6;
        NSMutableSet<NSString *> *set=occupied[bus]?:[NSMutableSet set];
        for(NSUInteger p=1;p<=maxPort;p++) {
            NSString *candidate=[NSString stringWithFormat:@"%lu",(unsigned long)p];
            if(![set containsObject:candidate]){[set addObject:candidate];break;}
        }
        occupied[bus]=set;
    }
    return occupied;
}
// Both preflight and task launch must resolve the same GPU and backend.
// ChimeraVM's explicit flags take precedence over legacy Neptune aliases.
static NSString *_Nullable VIMResolveWindowsGPU(NSDictionary *configuration,NSDictionary *environment,NSError **error) {
    NSArray<NSString *> *arguments=NSProcessInfo.processInfo.arguments;
    NSUInteger index=[arguments indexOfObject:@"--windows-gpu"];
    if(index==NSNotFound)return VIMEffectiveWindowsGPU(configuration,environment);
    NSString *gpu=index+1<arguments.count?arguments[index+1]:@"";
    if([gpu isEqual:@"neptune"])return @"virtio-gpu";
    if([@[@"vmware-svga",@"virtio-gpu",@"vga"] containsObject:gpu])return gpu;
    if(error)*error=VIMSessionError(@"--windows-gpu requires vmware-svga, virtio-gpu, or vga.");
    return nil;
}
static NSString *_Nullable VIMResolveRequestedNeptuneBackend(NSDictionary *configuration,NSDictionary *environment,BOOL *outExplicitOverride,NSError **error) {
    if(outExplicitOverride)*outExplicitOverride=NO;
    NSArray<NSString *> *arguments=NSProcessInfo.processInfo.arguments;
    NSUInteger dxFlag=[arguments indexOfObject:@"--virtio-dx-backend"];
    if(dxFlag!=NSNotFound) {
        NSString *value=dxFlag+1<arguments.count?arguments[dxFlag+1].lowercaseString:@"";
        if(![@[@"auto",@"dxmt",@"d3dmetal"] containsObject:value]) {
            if(error)*error=VIMSessionError(@"--virtio-dx-backend requires auto, dxmt, or d3dmetal.");
            return nil;
        }
        if(outExplicitOverride)*outExplicitOverride=YES;
        return value;
    }
    NSUInteger cliIndex=[arguments indexOfObject:@"--neptune-backend"];
    if(cliIndex!=NSNotFound) {
        NSString *value=cliIndex+1<arguments.count?[arguments[cliIndex+1] lowercaseString]:@"";
        if(![@[@"dxmt",@"d3dmetal"] containsObject:value]) {
            if(error)*error=VIMSessionError(@"--neptune-backend requires dxmt or d3dmetal.");
            return nil;
        }
        if(outExplicitOverride)*outExplicitOverride=YES;
        return value;
    }
    NSString *envBackend=environment[@"VIM_NEPTUNE_BACKEND"];
    if(envBackend.length) {
        NSString *value=[envBackend stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet].lowercaseString;
        if(![@[@"dxmt",@"d3dmetal"] containsObject:value]) {
            if(error)*error=VIMSessionError(@"VIM_NEPTUNE_BACKEND must be dxmt or d3dmetal.");
            return nil;
        }
        if(outExplicitOverride)*outExplicitOverride=YES;
        return value;
    }
    if(outExplicitOverride)*outExplicitOverride=([environment[@"VIM_VIRTIO_DX_BACKEND"] length]||[environment[@"VAG_DIRECTX_BACKEND"] length]);
    return VIMEffectiveVirtIOGPUBackend(configuration,environment);
}
static BOOL VIMNeptuneLaunchIsAutomated(BOOL explicitOverride) {
    if(explicitOverride)return YES;
    NSArray<NSString *> *arguments=NSProcessInfo.processInfo.arguments;
    return [arguments containsObject:@"--guest-diagnostics"]||
           [arguments containsObject:@"--guest-diagnostics-root"]||
           [arguments containsObject:@"--background"];
}
static NSString *_Nullable VIMResolveKosmicKrispLibraryInLibPaths(NSString *colonSeparatedPaths) {
    if(!colonSeparatedPaths.length)return nil;
    NSFileManager *fm=NSFileManager.defaultManager;
    for(NSString *dir in [colonSeparatedPaths componentsSeparatedByString:@":"]) {
        if(!dir.length)continue;
        NSString *candidate=[dir stringByAppendingPathComponent:@"libvulkan_kosmickrisp.dylib"];
        if([fm isReadableFileAtPath:candidate])return candidate;
    }
    return nil;
}
static NSArray<NSDictionary *> *VIMActiveWindowsShares(NSDictionary *config) {
    if(!VIMSharedFoldersEnabled()||!VIMWindowsPreferenceEnabled(config,@"SharedFoldersEnabled"))return @[];
    return [config[@"SharedFolders"] isKindOfClass:NSArray.class]?config[@"SharedFolders"]:@[];
}
static BOOL VIMApplyAudioDeviceEnvironment(NSMutableDictionary *environment,NSDictionary *config,NSString *audioInput,NSError **error) {
    // Never inherit a developer's routing override into an unrelated VM.
    [environment removeObjectForKey:@"VIM_AUDIO_OUTPUT_DEVICE"];
    [environment removeObjectForKey:@"VIM_AUDIO_INPUT_DEVICE"];
    if(config[@"AudioEnabled"]&&![config[@"AudioEnabled"] boolValue])return YES;
    for(NSNumber *input in @[@NO,@YES]) {
        NSString *uid=input.boolValue?audioInput:VIMAudioSelection(config,NO);
        if([@[@"default",@"disabled"] containsObject:uid])continue;
        NSArray *devices=VIMHostAudioDevices(input.boolValue);NSDictionary *choice=nil;
        for(NSDictionary *device in devices)if([device[@"UID"] isEqual:uid])choice=device;
        NSUInteger matches=0;for(NSDictionary *device in devices)if([device[@"Name"] isEqual:choice[@"Name"]])matches++;
        if(!choice||matches!=1) {
            if(error)*error=VIMSessionError(VIMLocalized(@"session.the-selected-sound-device-is-unavailable-or-has-a-duplicate", @"The selected sound device is unavailable or has a duplicate name. Choose Default or another device in Sound settings."));
            return NO;
        }
        environment[input.boolValue?@"VIM_AUDIO_INPUT_DEVICE":@"VIM_AUDIO_OUTPUT_DEVICE"]=choice[@"Name"];
    }
    return YES;
}
static BOOL VIMPrepareOpenGLSurfaceEndpoint(VIMDisplayConnection *connection,pid_t pid,
    NSString *runtimeDirectory,NSError **error) {
    NSError *failure=nil;NSString *service=[connection enableSurfaceTransportForRendererPID:pid error:&failure];
    if(!service){if(error)*error=failure?:VIMSessionError(VIMLocalized(@"session.the-opengl-renderer-could-not-be-connected", @"The OpenGL renderer could not be connected."));return NO;}
    NSMutableArray<NSString *> *paths=[NSMutableArray arrayWithObject:[runtimeDirectory stringByAppendingPathComponent:@"graphics-endpoint.plist"]];
    NSString *explicitEndpoint=NSProcessInfo.processInfo.environment[@"VIM_OPENGL_DISPLAY_ENDPOINT"];
    if(explicitEndpoint.length)[paths addObject:explicitEndpoint];
    NSDictionary *description=@{@"Version":@1,@"Service":service,@"RendererPID":@(pid)};
    for(NSString *path in paths) {
        NSDictionary *attributes=[NSFileManager.defaultManager attributesOfItemAtPath:path.stringByDeletingLastPathComponent error:NULL];
        BOOL privateDirectory=[attributes[NSFileType] isEqual:NSFileTypeDirectory] &&
            [attributes[NSFileOwnerAccountID] unsignedIntValue]==getuid() &&
            !([attributes[NSFilePosixPermissions] unsignedIntValue]&0077);
        if(!privateDirectory || ![description writeToFile:path atomically:YES] ||
           ![NSFileManager.defaultManager setAttributes:@{NSFilePosixPermissions:@0600} ofItemAtPath:path error:NULL]) {
            if(error)*error=VIMSessionError(VIMLocalized(@"session.the-graphics-display-connection-could-not-be-prepared", @"The graphics display connection could not be prepared."));return NO;
        }
    }
    return YES;
}
static NSString *VIMMultiMachineDiagnosticDirectory(NSArray<NSString *> *arguments,VIMMachine *machine) {
    NSUInteger option=[arguments indexOfObject:@"--guest-diagnostics-root"];
    if(option==NSNotFound||option+1>=arguments.count||![arguments[option+1] isAbsolutePath])return nil;
    NSUUID *identifier=[[NSUUID alloc] initWithUUIDString:machine.configuration[@"Identifier"]];
    if(!identifier)return nil;
    NSString *root=arguments[option+1];
    NSString *directory=[root stringByAppendingPathComponent:identifier.UUIDString];
    // Explicit developer opt-in only. Each session retains its own serialized
    // QMP/QGA owners and command files; no shared Result.json/second client.
    for(NSString *path in @[root,directory]) {
        NSError *error=nil;struct stat info;
        if(![NSFileManager.defaultManager createDirectoryAtPath:path withIntermediateDirectories:YES
            attributes:@{NSFilePosixPermissions:@0700} error:&error]||
            lstat(path.fileSystemRepresentation,&info)||!S_ISDIR(info.st_mode)||
            info.st_uid!=getuid()||(info.st_mode&077))return nil;
    }
    return directory;
}
@interface VIMStoppedMacView : NSView
@property NSImageView *wallpaper;
@property NSString *guest;
@property NSURL *machineURL;
@property VIMPlayButton *playButton;
@property NSImageView *mark;
@property NSTextField *nameField;
- (instancetype)initWithMachine:(VIMMachine *)machine target:(id)target action:(SEL)action;
@end
@implementation VIMStoppedMacView
- (instancetype)initWithMachine:(VIMMachine *)machine target:(id)target action:(SEL)action {
    if((self=[super initWithFrame:NSZeroRect])) {
        NSString *guest=machine.guest;
        NSString *name=machine.name;
        self.guest=guest;self.machineURL=machine.URL;self.wantsLayer=YES;self.layer.masksToBounds=YES;
        NSImage *image=VIMLibraryThumbnailForMachine(machine);
        self.wallpaper=[NSImageView new];
        self.wallpaper.image=image;
        self.wallpaper.imageScaling=NSImageScaleProportionallyUpOrDown;
        // This presentation is frame-laid-out, not a sizing contract for the
        // window. Neither wallpaper size nor a capped proportional Play button
        // may propagate a minimum/maximum window width through Auto Layout.
        self.wallpaper.accessibilityElement=NO;
        [self addSubview:self.wallpaper];
        NSVisualEffectView *material=[NSVisualEffectView new];material.material=NSVisualEffectMaterialUnderWindowBackground;
        material.blendingMode=NSVisualEffectBlendingModeWithinWindow;material.state=NSVisualEffectStateActive;
        material.frame=self.bounds;material.autoresizingMask=NSViewWidthSizable|NSViewHeightSizable;
        material.accessibilityElement=NO;[self addSubview:material];
        self.playButton=[VIMPlayButton new];self.playButton.target=target;self.playButton.action=action;
        self.playButton.bordered=NO;self.playButton.contentTintColor=NSColor.controlAccentColor;
        self.playButton.imageScaling=NSImageScaleProportionallyDown;
        self.playButton.toolTip=VIMLocalized(@"session.start-this-mac", @"Start this virtual machine");self.playButton.accessibilityLabel=[NSString stringWithFormat:VIMLocalized(@"ui.start", @"Start %@"),name];self.playButton.keyEquivalent=@"\r";
        [self addSubview:self.playButton];
        NSImage *product=VIMGuestProductImage(guest);
        if(!product&&VIMIsAnyWindowsGuestIdentifier(guest))
            product=VIMGuestIconImage(guest);
        else if(!product&&![@[@"tiger",@"leopard",@"snowleopard"] containsObject:guest])
            product=[NSImage imageNamed:[guest stringByAppendingString:@"Roundel"]];
        self.mark=[NSImageView new];
        self.mark.image=product?:NSApp.applicationIconImage;
        self.mark.imageScaling=NSImageScaleProportionallyUpOrDown;[self addSubview:self.mark];
        self.nameField=[NSTextField labelWithString:name];self.nameField.font=[NSFont systemFontOfSize:38 weight:NSFontWeightLight];
        self.nameField.textColor=NSColor.labelColor;self.nameField.lineBreakMode=NSLineBreakByTruncatingTail;
        [self addSubview:self.nameField];
    }return self;
}
- (void)layout {
    [super layout];
    NSSize image=self.wallpaper.image.size;
    CGFloat scale=MAX(NSWidth(self.bounds)/MAX(1,image.width),NSHeight(self.bounds)/MAX(1,image.height));
    NSSize size=NSMakeSize(image.width*scale,image.height*scale);
    self.wallpaper.frame=NSMakeRect(NSMidX(self.bounds)-size.width/2,NSMidY(self.bounds)-size.height/2,size.width,size.height);
    CGFloat diameter=MIN(260,MAX(160,NSWidth(self.bounds)*.205));
    diameter=MIN(diameter,MAX(120,NSHeight(self.bounds)-56-28-24));
    CGFloat bottom=NSMidY(self.bounds)-(diameter+28+56)/2;
    self.playButton.frame=NSMakeRect(NSMidX(self.bounds)-diameter/2,bottom+56+28,diameter,diameter);
    // A truncating NSTextField's intrinsic width can depend on its last frame.
    // Measure the full title instead, so repeated layouts never shrink it.
    NSSize titleSize=[self.nameField.stringValue sizeWithAttributes:@{NSFontAttributeName:self.nameField.font}];
    CGFloat nameWidth=MIN(ceil(titleSize.width)+8,MAX(0,NSWidth(self.bounds)-64-56-12));
    CGFloat identityWidth=56+12+nameWidth,nameHeight=ceil(titleSize.height)+4;
    CGFloat left=NSMidX(self.bounds)-identityWidth/2;
    self.mark.frame=NSMakeRect(left,bottom,56,56);
    self.nameField.frame=NSMakeRect(left+56+12,bottom+(56-nameHeight)/2,nameWidth,nameHeight);
}
- (void)viewDidChangeEffectiveAppearance {
    [super viewDidChangeEffectiveAppearance];
    NSURL *thumbURL=VIMMachineThumbnailURL(self.machineURL);
    NSImage *thumb=thumbURL?[[NSImage alloc] initWithContentsOfURL:thumbURL]:nil;
    self.wallpaper.image=(thumb&&thumb.size.width>0&&thumb.size.height>0)?thumb:VIMGuestWallpaperImage(self.guest);
    self.needsLayout=YES;
}
@end
static NSString *const VIMUSBMenuTitle=@"USB Devices";
static NSString *const VIMToolbarMenuTitleIdentifier=@"VIMToolbarMenuTitle";
static NSString *ToolbarMenuTitle(NSMenu *menu) {
    NSMenuItem *first=menu.itemArray.firstObject;
    return [first.identifier isEqual:VIMToolbarMenuTitleIdentifier]?first.title:nil;
}
static NSMenu *WithToolbarMenuTitle(NSMenu *menu,NSString *title) {
    if(title.length&&!ToolbarMenuTitle(menu)) {
        // Rebuilding a grouped pull-down menu removes AppKit's title slot.
        // Restore it before real actions/devices, or entry zero disappears.
        NSMenuItem *item=[[NSMenuItem alloc] initWithTitle:title action:nil keyEquivalent:@""];
        item.identifier=VIMToolbarMenuTitleIdentifier;item.enabled=NO;
        [menu insertItem:item atIndex:0];
    }
    return menu;
}
// NSMenuToolbarItem/NSToolbarItemGroup copy menus while constructing their
// controls. NSMenu does not retain/copy its delegate contract for us. Preserve
// the logical kind and delegate so these copies stay live, not boot snapshots.
@interface VIMLiveDeviceMenu : NSMenu
@property(copy) NSString *deviceKind;
@end
@implementation VIMLiveDeviceMenu
- (id)copyWithZone:(NSZone *)zone {
    VIMLiveDeviceMenu *copy=[super copyWithZone:zone];
    copy.deviceKind=self.deviceKind;copy.delegate=self.delegate;return copy;
}
@end
@interface VIMSession () <NSWindowDelegate,NSMenuItemValidation,NSMenuDelegate,NSToolbarDelegate,NSToolbarItemValidation,VIMPerformanceMonitorDataSource,NSPopoverDelegate>
@property VIMMachine *machine;
@property VIMPerformanceMonitorController *performanceMonitor;
@property(copy) NSString *launchedPriorityExecutables;
@property NSTask *task;
@property NSFileHandle *log;
@property VIMMetalView *displayView;
@property VIMDisplayConnection *displayConnection;
@property VIMQMPConnection *control;
@property(copy) NSString *windowsRuntimeArchitecture;
@property VIMGuestAgent *guestAgent;
@property(copy) NSDictionary<NSString *, NSString *> *debugLaunchEnvironment;
@property(copy) NSString *debugQMPPath;
@property(copy) NSString *debugQGAPath;
@property(copy) NSString *debugSessionID;
@property uint32_t lastRequestedScalePercent;
@property VIMOpenGLSetup *openGLSetup;
@property BOOL developmentSetupDeferred;
@property BOOL openGLDesktopMonitoring;
@property BOOL openGLLargeResizeReady;
@property BOOL openGLSetupMediaAttached;
@property BOOL openGLRestartAttempted;
@property BOOL legacyTabletGuest;
@property BOOL legacyTabletObserved;
@property NSUInteger tabletTrim;
@property NSUInteger automaticTabletTrim;
@property BOOL legacyTabletObservationPending;
@property NSUInteger legacyTabletObservationAttempts;
@property BOOL tigerUpdateIgnoresChecked;
@property BOOL tigerUpdateIgnoresPending;
@property NSUInteger tigerUpdateIgnoresFailures;
@property VIMGuestProgress *guestProgress;
@property NSData *guestStatusTool;
@property NSTextField *guestStatus;
@property NSView *setupNotice;
@property(copy) NSString *setupNoticeHeading;
@property(copy) NSString *closedSetupNoticeHeading;
@property BOOL previewSetupNotice;
@property NSTimer *guestTimer;
@property BOOL guestPending;
@property NSURL *pendingHostConnectionURL;
@property(copy) void (^pendingHostConnectionCompletion)(NSError *);
- (void)servicePendingHostConnection;
@property NSString *diagnosticDirectory;
@property BOOL diagnosticPending;
@property NSDictionary *observedDisplayMode;
- (void)applyDisplayMode:(NSString *)mode completion:(void (^)(NSDictionary *,NSError *))completion;
@property(weak) NSWindow *diagnosticAboutWindow;
@property(nonatomic) BOOL preparationRequested;
@property(nonatomic) BOOL installationRequested;
@property BOOL mojaveOpenGLSelectionChecked;
@property BOOL automaticInstallation;
@property BOOL relaunchForGraphics;
@property BOOL relaunchForGuestReboot;
@property BOOL bootToFirmwareOnStart;
@property BOOL relaunchToFirmware;
@property NSTimer *firmwareBootTimer;
@property NSUInteger firmwareBootStep;
@property NSArray<NSDate *> *recentGuestReboots;
@property NSTimer *handoffTimer;
@property NSString *reconciledBoot;
@property NSString *hostAssemblyCheckedBoot;
@property NSString *hostAssemblyRetryBoot;
@property NSUInteger hostAssemblyTransportFailures;
@property NSTimeInterval hostAssemblyRetryAfter;
@property(nonatomic) NSDictionary *completionGuestReport;
@property(nonatomic) NSUInteger reconciliationAttempts;
@property(nonatomic) BOOL repairRequested;
@property BOOL verifiedUpdateRepair;
@property BOOL explicitRepair;
@property BOOL repairArchivePending;
@property(nonatomic) BOOL preparing;
@property VIMInstallationActivity *sleepActivity;
@property NSString *lastGuestMessage;
@property NSTextField *status;
@property NSString *runtimeDirectory;
@property NSButton *shutdownButton;
@property NSTimer *resizeTimer;
@property CFAbsoluteTime lastLiveResizeSentAt;
@property NSSize lastRequestedSize;
@property BOOL resizeArmed;
@property BOOL hostAssemblyDisplayBootstrap;
@property NSString *displaySizedBoot;
@property NSString *displaySelectedBoot;
@property NSDate *displaySelectionRetryAfter;
@property BOOL displayPolicyRestartRequired;
@property NSString *sleepDisabledBoot;
@property NSString *mavericksSMBCheckedBoot;
@property NSString *usernameBoot;
@property VIMClipboardBridge *clipboard;
@property VIMClipboardBridge *powerBridge;
@property VIMPrecisionTouchpad *precisionTouchpad;
@property NSString *powerConfiguredBoot;
@property NSDate *powerRetryAfter;
@property NSUInteger audioTraceEpoch;
@property NSNumber *clipboardUID;
@property VIMSMBService *smbService;
@property VIMNetworkClient *networkClient;
@property BOOL networkStarting;
@property BOOL networkLinkConnected;
@property BOOL clipboardPending;
@property BOOL clipboardSharingEnabled;
@property BOOL bootPolicyPending;
@property NSString *bootPolicyCheckedBoot;
@property NSString *mojaveAppPolicyBoot;
@property NSString *clipboardFailure;
@property NSString *clipboardConfiguredBoot;
@property NSDate *clipboardRetryAfter;
@property NSMutableDictionary<NSString *,NSString *> *usbAttached;
@property NSArray<NSDictionary *> *audioOutputChoices;
@property NSArray<NSDictionary *> *audioInputChoices;
@property BOOL audioChoicesPending;
@property NSArray<NSString *> *guestIPAddresses;
@property NSTimer *statusTimer;
@property BOOL statusPending;
@property BOOL runStateQueryFailed;
@property NSString *lastRunState;
@property (copy) NSString *effectiveX87Mode;
@property BOOL pauseTransitionPending;
@property BOOL wakePending;
@property BOOL shutdownRequested;
@property BOOL forceResetRequested;
@property VIMModernSetup *modernSetup;
@property BOOL modernSetupReportActive;
@property NSTimer *controlRetryTimer;
@property VIMUSBClient *usbClient;
- (void)ensureUSBClient;
@property BOOL usbOperationPending;
@property BOOL pointerDeviceSynced;
@property NSUInteger inputGeneration;
@property NSMutableArray<dispatch_block_t> *inputWaitingForPointer;
@property BOOL closeAfterShutdown;
@property int machineLock;
@property NSStackView *statePanel;
@property NSTextField *stateLabel;
@property NSButton *stateAction;
@property(nonatomic) BOOL retinaEnabled;
@property(nonatomic) NSString *displayMode;
@property NSString *displayToolDirectory;
@property BOOL displayModePending;
@property NSString *insertedMediaPath;
@property NSString *insertedMediaFormat;
@property BOOL mediaChangePending;
@property NSMutableDictionary<NSNumber *,NSDictionary *> *additionalMedia;
@property NSMutableSet<NSNumber *> *imageDevices;
@property VIMVMwareToolsController *vmwareTools;
@property NSView *transferHUD;
@property NSImageView *transferHUDIcon;
@property NSTextField *transferHUDTitle;
@property NSTextField *transferHUDDetail;
@property NSProgressIndicator *transferHUDProgress;
@property NSButton *transferHUDCancelButton;
@property NSTimer *transferHUDShowTimer;
@property NSTimer *transferHUDHideTimer;
@property VIMFileTransferProgress *pendingTransferProgress;
@property(nonatomic) BOOL guestComputeActive;
@property NSLock *vmActivityLock;
@property id vmActivity;
@property id screenParamsObserver;
@property id windowScreenObserver;
@property VIMInputCoalescer *inputCoalescer;
@property uint32_t lastRequestedRefreshMHz;
@property NSTask *swtpmTask;
@property NSString *swtpmSocketPath;
@property BOOL tpmDeviceAttached;
@property NSString *launchedWindowsGPU;
@property NSString *launchedVirtIOGPUBackend;
@property BOOL launchedVirtIOTCLOResize;
@property NSString *launchedDriverSignatureCompat;
@property NSString *launchedGuestDriverPath;
@property NSString *autoMountedOpticalPath;
@property uint64_t insertedMediaDev;
@property uint64_t insertedMediaInode;
@property(weak) NSToolbarItem *performanceMonitorToolbarItem;
@property(weak) NSToolbarItem *pauseToolbarItem;
- (void)refreshSharingToolbarMenu;
@property BOOL forceDXMTFallback;
@property NSPopover *performancePopover;
@property BOOL performancePopoverPinned;
@property NSTimer *performanceTimer;
@property NSButton *perfPinButton;
@property VIMPerfPillView *perfStatusPill;
@property VIMPerfPillView *perfStatusDot;
@property NSTextField *perfStatusLabel;
@property NSTextField *perfFPSValueLabel;
@property NSTextField *perfFPSSubLabel;
@property NSTextField *perfCPUValueLabel;
@property NSTextField *perfCPUSubLabel;
@property NSTextField *perfMemValueLabel;
@property NSTextField *perfMemSubLabel;
@property NSTextField *perfDisplayLabel;
@property NSTextField *perfGPULabel;
@property NSTextField *perfCPULabel;
@property VIMPerfPillView *perfToolsDot;
@property NSTextField *perfToolsLabel;
@property uint64_t perfLastCPUNanos;
@property CFTimeInterval perfLastSampleTime;
@property double perfLastCPUPct;
@property BOOL restoreToolbarAfterFullScreen;
@property VIMSharedFolderServer *sharedFolderServer;
@property VIMWindowsGuestAgent *windowsAgent;
@property BOOL windowsSharesSyncPending;
@property BOOL windowsSharesSyncInFlight;
@property(strong,nullable) NSMutableArray<void (^)(BOOL, NSString *_Nullable)> *pendingSharesSyncCompletions;
@property BOOL windowsToolsUpdateChecked;
@property(copy,nullable) NSString *windowsToolsCheckedVersion;
@property(copy,nullable) NSString *windowsToolsUpdateAlertedSignature;
@property BOOL windowsDiagnosticClipboardBypass;
@property(nonatomic, strong, nullable) VIMExpressInstallState *expressState;
@property(nonatomic, strong, nullable) NSVisualEffectView *expressBackdropView;
@property(nonatomic, strong, nullable) VIMExpressOverlayView *expressOverlayView;
@property(nonatomic, strong, nullable) NSTimer *expressTickTimer;
@property(nonatomic, strong, nullable) NSTimer *expressOVMFCDKeyTimer;
@property(nonatomic) NSUInteger expressOVMFCDKeyTicks;
@property(nonatomic, copy, nullable) NSString *launchedWindowsFirmware;
@property(nonatomic, strong, nullable) NSTimer *expressLogonCompleteGraceTimer;
@property(nonatomic) BOOL expressReadyTransitionStarted;
@property(nonatomic) BOOL expressEarlyMediaPurgeInFlight;
@property(nonatomic) BOOL expressPendingRebootScrim;
@property(nonatomic) NSTimeInterval expressLastTickUptime;
@property(nonatomic) NSTimeInterval expressLastSaveUptime;
@property(nonatomic) NSTimeInterval expressLastStallCheckUptime;
@property(nonatomic) NSTimeInterval expressBootStartedUptime;
@property(nonatomic) NSTimeInterval expressAeroPhaseStartedUptime;
@property(nonatomic) BOOL expressArchDetectedThisBoot;
@property(nonatomic) BOOL expressArchProbeInFlight;
@property(nonatomic) BOOL expressBlockStatsInFlight;
@property(nonatomic) BOOL expressVisualHashValid;
@property(nonatomic) uint64_t expressLastVisualHash;
@property(nonatomic) NSTimeInterval expressLastVisualChangeUptime;
@property(nonatomic) BOOL expressVisualFreezePaused;
@property(nonatomic) uint64_t expressLastSystemWriteBytes;
@property(nonatomic) uint64_t expressLastSystemReadBytes;
@property(nonatomic) uint64_t expressLastCDReadBytes;
@property(nonatomic) uint64_t expressLastTotalIOBytes;
@property(nonatomic) BOOL expressHasBlockBaseline;
@property(nonatomic) NSTimeInterval expressLastDiskActivityUptime;
@property(nonatomic) NSTimeInterval expressLastCDActivityUptime;
@property(nonatomic) NSTimeInterval expressLastCDOrDiskActivityUptime;
@property(nonatomic) uint64_t expressLastCPUNanos;
@property(nonatomic) NSTimeInterval expressLastCPUSampleUptime;
@property(nonatomic) double expressLastCPUCoreFrac;
@property(nonatomic) NSTimeInterval expressLastCPUActiveUptime;
@property(nonatomic) NSTimeInterval expressLastCPULowActiveUptime;
@property NSMutableDictionary<NSString *,NSDictionary *> *usbAttachedDevices;
@property NSArray<NSDictionary *> *preservedUSBDevices;
@property NSMutableArray<NSDictionary *> *pendingBootUSBAttachments;
@property NSTimer *diagnosticTimer;
@property NSTimeInterval lastThumbnailCaptureUptime;
@property NSTimer *thumbnailTimer;
@property BOOL thumbnailCaptureInFlight;
@property(copy,nullable) NSString *launchedNeptuneBackend;
@property(copy,nullable) NSString *launchedCPUBackend;
@property NSUInteger launchedWindowsVRAMMiB;
@property BOOL virtioFsDeviceAttached;
@property uint64_t virtioFsSharesGeneration;
@property NSTimer *virtioFsFallbackTimer;
@property BOOL virtioFsFallbackActive;
- (void)stopSwtpmTask;
@property BOOL windowsKB4474419BannerDismissed;
@property BOOL windowsUpdatesInstallInFlight;
@property NSUInteger ephemeralUpdatesSlot;
@property(copy,nullable) NSString *ephemeralUpdatesISOPath;
@property(strong,nullable) VIMWindowsUpdateDownloadHandle *windowsUpdatesDownloadHandle;
@property BOOL pendingGuestToolsVirtioFsAutoMountTriggered;
@property NSTimer *clockSyncTimer;
@property BOOL windowsAgentWasConnected;
@property BOOL hadKeyFocusForClipboard;
@property NSTimeInterval lastFocusLostUptime;
@property NSUInteger windowsSharesRetryCount;
@property NSTimer *windowsSharesRetryTimer;
@property(copy,nullable) NSString *windowsSharesLastError;
@property NSMutableDictionary<NSString *,NSMutableDictionary *> *activeFileDrops;
@property VIMTransferHUDView *agentTransferHUD;
@property NSTimer *agentTransferHUDHideTimer;
@property NSUInteger agentTransferHUDGeneration;
@property(nullable) VIMSessionBannerAccessoryController *windowsBannerController;
@property(nullable) VIMSessionBannerItem *activeBannerItem;
@property NSMutableArray<VIMSessionBannerItem *> *bannerQueue;
@property BOOL suppressBannerResize;
@property BOOL windowsInstallerEjectPrompted;
@property NSTimer *windowsGuestToolsPromptTimer;
@property BOOL windowsGuestToolsBannerDismissed;
@property BOOL guestToolsISOMountedThisBoot;
@property BOOL windowsInstallerWasRunning;
@property(copy,nullable) NSDictionary *lastPersistedGuestToolsSnapshot;
@property NSSize persistedAutoFitLogicalSize;
@property BOOL preservingPersistedAutoFitTarget;
@property BOOL windowsDPISyncInFlight;
@property NSInteger lastRequestedWindowsDPI;
@property BOOL windowsTLSFixInFlight;
@property BOOL windowsTLSFixAttempted;
@property BOOL expressSetupISOAttached;
@property BOOL expressFloppyAttached;
@property BOOL expressInstallCleanupInFlight;
@property BOOL expressInstallCleanupDone;
@property NSTimer *expressInstallCleanupTimer;
@property BOOL startupCoordinationPending;
@end

@interface VIMVMwareToolsDownloader : NSObject <NSURLSessionDownloadDelegate>
@property (copy) NSString *downloadKey;
@property (copy) NSString *installerSHA256;
@property (copy) NSString *destinationPath;
@property (weak) NSWindow *parentWindow;
@property NSWindow *sheetWindow;
@property NSTextField *statusLabel;
@property NSProgressIndicator *progressBar;
@property NSURLSession *urlSession;
@property NSURLSessionDownloadTask *downloadTask;
@property BOOL cancelled;
@property BOOL finished;
@property (copy) void (^completion)(NSString *_Nullable isoPath,NSError *_Nullable error);
- (void)startWithURL:(NSURL *)url;
@end

@interface VIMInputCoalescer ()
@property(nonatomic, readwrite) NSUInteger inFlightCount;
@property(nonatomic) NSTimeInterval lastDispatchTime;
@property(nonatomic) BOOL hasPendingAbsX;
@property(nonatomic) BOOL hasPendingAbsY;
@property(nonatomic) int64_t pendingAbsX;
@property(nonatomic) int64_t pendingAbsY;
@property(nonatomic) BOOL hasPendingRel;
@property(nonatomic) int64_t pendingRelX;
@property(nonatomic) int64_t pendingRelY;
@property(nonatomic, strong, nullable) NSTimer *flushTimer;
@end

@implementation VIMInputCoalescer

- (instancetype)init {
    if ((self = [super init])) {
        // Sample motion independently of display refresh. Keep QMP backpressure
        // for high-polling mice even when a reply takes longer than 4 ms.
        _minDispatchInterval = 0.004;
    }
    return self;
}

- (void)dealloc {
    [_flushTimer invalidate];
    _flushTimer = nil;
}

- (NSTimeInterval)currentTime {
    return self.clockProvider ? self.clockProvider() : CACurrentMediaTime();
}

- (BOOL)hasPendingPointerMove {
    NSAssert(NSThread.isMainThread, @"VIMInputCoalescer -hasPendingPointerMove must run on main thread");
    return self.hasPendingAbsX || self.hasPendingAbsY || self.hasPendingRel;
}

+ (BOOL)isPureAxisEvents:(NSArray<NSDictionary *> *)events type:(NSString *)expectedType {
    if (!events.count) return NO;
    for (NSDictionary *ev in events) {
        if (![ev isKindOfClass:NSDictionary.class]) return NO;
        if (![ev[@"type"] isEqual:expectedType]) return NO;
        NSDictionary *data = ev[@"data"];
        if (![data isKindOfClass:NSDictionary.class]) return NO;
        NSString *axis = data[@"axis"];
        if (![axis isEqual:@"x"] && ![axis isEqual:@"y"]) return NO;
        if (![data[@"value"] isKindOfClass:NSNumber.class]) return NO;
    }
    return YES;
}

- (NSMutableArray<NSDictionary *> *)takePendingMoveEvents {
    NSMutableArray<NSDictionary *> *out = [NSMutableArray array];
    if (self.hasPendingAbsX) {
        [out addObject:@{@"type": @"abs", @"data": @{@"axis": @"x", @"value": @(self.pendingAbsX)}}];
        self.hasPendingAbsX = NO;
    }
    if (self.hasPendingAbsY) {
        [out addObject:@{@"type": @"abs", @"data": @{@"axis": @"y", @"value": @(self.pendingAbsY)}}];
        self.hasPendingAbsY = NO;
    }
    if (self.hasPendingRel) {
        if (self.pendingRelX != 0) {
            [out addObject:@{@"type": @"rel", @"data": @{@"axis": @"x", @"value": @(self.pendingRelX)}}];
        }
        if (self.pendingRelY != 0) {
            [out addObject:@{@"type": @"rel", @"data": @{@"axis": @"y", @"value": @(self.pendingRelY)}}];
        }
        self.hasPendingRel = NO;
        self.pendingRelX = 0;
        self.pendingRelY = 0;
    }
    return out;
}

- (void)dispatchBatch:(NSArray<NSDictionary *> *)batch {
    if (!batch.count) return;
    [self.flushTimer invalidate];
    self.flushTimer = nil;
    self.lastDispatchTime = [self currentTime];
    void (^handler)(NSArray<NSDictionary *> *, void (^)(void)) = self.dispatchHandler;
    if (!handler) return;
    self.inFlightCount++;
    __weak VIMInputCoalescer *weakSelf = self;
    __block BOOL finished = NO;
    void (^done)(void) = ^{
        void (^finishOnMain)(void) = ^{
            if (finished) return;
            finished = YES;
            VIMInputCoalescer *strongSelf = weakSelf;
            if (!strongSelf) return;
            if (strongSelf.inFlightCount > 0) strongSelf.inFlightCount--;
            if (strongSelf.inFlightCount == 0 && strongSelf.hasPendingPointerMove) {
                NSTimeInterval now = [strongSelf currentTime];
                if (strongSelf.minDispatchInterval <= 0 ||
                    (now - strongSelf.lastDispatchTime) >= strongSelf.minDispatchInterval) {
                    [strongSelf flushPendingMoveNow];
                } else {
                    [strongSelf scheduleFlushTimerAt:now];
                }
            }
        };
        if (NSThread.isMainThread) {
            finishOnMain();
        } else {
            dispatch_async(dispatch_get_main_queue(), finishOnMain);
        }
    };
    handler(batch, done);
}

- (void)scheduleFlushTimerAt:(NSTimeInterval)now {
    if (self.flushTimer || !self.hasPendingPointerMove) return;
    NSTimeInterval remaining = self.minDispatchInterval - (now - self.lastDispatchTime);
    if (remaining < 0.001) remaining = 0.001;
    __weak VIMInputCoalescer *weakSelf = self;
    NSTimer *timer = [NSTimer timerWithTimeInterval:remaining repeats:NO block:^(NSTimer *t) {
        (void)t;
        VIMInputCoalescer *strongSelf = weakSelf;
        if (!strongSelf) return;
        strongSelf.flushTimer = nil;
        if (strongSelf.inFlightCount == 0 && strongSelf.hasPendingPointerMove) {
            [strongSelf flushPendingMoveNow];
        }
    }];
    self.flushTimer = timer;
    [NSRunLoop.mainRunLoop addTimer:timer forMode:NSRunLoopCommonModes];
}

- (void)flushPendingMoveNow {
    [self.flushTimer invalidate];
    self.flushTimer = nil;
    NSArray<NSDictionary *> *pending = [self takePendingMoveEvents];
    if (pending.count) {
        [self dispatchBatch:pending];
    }
}

- (void)flushNow {
    NSAssert(NSThread.isMainThread, @"VIMInputCoalescer -flushNow must run on main thread");
    [self flushPendingMoveNow];
}

- (void)enqueueEvents:(NSArray<NSDictionary *> *)events {
    NSAssert(NSThread.isMainThread, @"VIMInputCoalescer -enqueueEvents: must run on main thread");
    if (!events.count) return;
    if ([self.class isPureAxisEvents:events type:@"abs"]) {
        if (self.hasPendingRel) {
            [self flushPendingMoveNow];
        }
        for (NSDictionary *ev in events) {
            NSDictionary *data = ev[@"data"];
            int64_t val = [data[@"value"] longLongValue];
            if ([data[@"axis"] isEqual:@"x"]) {
                self.pendingAbsX = val;
                self.hasPendingAbsX = YES;
            } else {
                self.pendingAbsY = val;
                self.hasPendingAbsY = YES;
            }
        }
        NSTimeInterval now = [self currentTime];
        if (self.inFlightCount == 0 &&
            (self.minDispatchInterval <= 0 ||
             self.lastDispatchTime <= 0 ||
             (now - self.lastDispatchTime) >= self.minDispatchInterval)) {
            [self flushPendingMoveNow];
        } else if (self.inFlightCount == 0) {
            [self scheduleFlushTimerAt:now];
        }
        return;
    }
    if ([self.class isPureAxisEvents:events type:@"rel"]) {
        if (self.hasPendingAbsX || self.hasPendingAbsY) {
            [self flushPendingMoveNow];
        }
        for (NSDictionary *ev in events) {
            NSDictionary *data = ev[@"data"];
            int64_t val = [data[@"value"] longLongValue];
            if ([data[@"axis"] isEqual:@"x"]) {
                self.pendingRelX += val;
            } else {
                self.pendingRelY += val;
            }
            self.hasPendingRel = YES;
        }
        NSTimeInterval now = [self currentTime];
        if (self.inFlightCount == 0 &&
            (self.minDispatchInterval <= 0 ||
             self.lastDispatchTime <= 0 ||
             (now - self.lastDispatchTime) >= self.minDispatchInterval)) {
            [self flushPendingMoveNow];
        } else if (self.inFlightCount == 0) {
            [self scheduleFlushTimerAt:now];
        }
        return;
    }
    // Discrete event (btn / key / wheel / mixed): flush any pending pointer
    // move strictly BEFORE the discrete event with zero coordinate skew.
    [self.flushTimer invalidate];
    self.flushTimer = nil;
    NSMutableArray<NSDictionary *> *batch = [self takePendingMoveEvents];
    [batch addObjectsFromArray:events];
    [self dispatchBatch:batch];
}

- (void)reset {
    NSAssert(NSThread.isMainThread, @"VIMInputCoalescer -reset must run on main thread");
    [self.flushTimer invalidate];
    self.flushTimer = nil;
    self.hasPendingAbsX = NO;
    self.hasPendingAbsY = NO;
    self.pendingAbsX = 0;
    self.pendingAbsY = 0;
    self.hasPendingRel = NO;
    self.pendingRelX = 0;
    self.pendingRelY = 0;
    self.inFlightCount = 0;
    self.lastDispatchTime = 0;
}

@end

@implementation VIMSession
+ (void)initialize {
    if(self!=VIMSession.class)return;
    [NSNotificationCenter.defaultCenter addObserverForName:@"VIMMachineRelocated" object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification *note){
        VIMSession *session=sessions[note.userInfo[@"Identifier"]];
        if(session&&!session.task.running){VIMMachine *fresh=[VIMMachine loadURL:note.userInfo[@"URL"] error:nil];if(fresh){session.machine=fresh;[session showStoppedScreen];[self syncPerformanceMonitorForSession:session];}}
    }];
    [NSNotificationCenter.defaultCenter addObserverForName:VIMMachineStartToBootMenuNotification object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification *note){
        VIMMachine *machine=[note.object isKindOfClass:VIMMachine.class]?(VIMMachine *)note.object:nil;
        if(!machine)return;
        NSWindow *window=[note.userInfo[@"Window"] isKindOfClass:NSWindow.class]?note.userInfo[@"Window"]:nil;
        NSError *error=nil;
        if(![VIMSession openMachine:machine bootToFirmware:YES error:&error]&&error)
            VIMPresentError(error,window?:sessions[SessionKey(machine)].window?:NSApp.mainWindow);
    }];
}
- (BOOL)expressInputLocked {
    return self.expressState!=nil&&self.expressState.shouldShowOverlay;
}
- (void)updateInstallationActivity {
    BOOL setup=self.machine.configuration[@"InstallerMedia"]!=nil||
        [self.machine.configuration[@"InstallState"] isEqual:@"patching"]||
        [self.machine.configuration[@"InstallState"] isEqual:@"host-populated"]||
        [self.machine.configuration[@"InstallState"] isEqual:@"express-installing"]||
        self.expressState.isActive;
    BOOL halted=[@[@"paused",@"suspended",@"shutdown",@"io-error",@"guest-panicked",@"internal-error",@"watchdog"] containsObject:self.lastRunState?:@""];
    BOOL active=self.task.running&&!halted&&(self.preparing||self.preparationRequested||self.installationRequested||
        (setup&&!self.completionGuestReport)||self.machine.hasPendingHostAssemblyVerification||self.machine.hasPendingGuestUpdate);
    if(active&&!self.sleepActivity) {
        NSString *reason=self.machine.windowsGuest
            ?VIMLocalized(@"session.installing-windows-in-a-virtual-machine", @"Installing Windows in a virtual machine")
            :VIMLocalized(@"session.installing-macos-in-a-virtual-mac", @"Installing macOS in a virtual machine");
        self.sleepActivity=[VIMInstallationActivity beginWithReason:reason];
    }
    else if(!active)self.sleepActivity=nil;
    [self updateVMActivity];
}
- (void)updateVMActivity {
    BOOL halted=[@[@"paused",@"suspended",@"shutdown",@"io-error",@"guest-panicked",@"internal-error",@"watchdog"] containsObject:self.lastRunState?:@""];
    NSWindow *win=self.window;
    BOOL windowVisible=self.displayView?[self.displayView isWindowVisiblyPresented]
        :(win&&win.visible&&!win.miniaturized&&
          (((win.occlusionState&NSWindowOcclusionStateVisible)!=0)||
           [NSProcessInfo.processInfo.environment[@"VIM_ASSUME_VISIBLE"] isEqual:@"1"]));
    BOOL focused=win&&!win.miniaturized&&win.visible&&(win.isKeyWindow||win.isMainWindow);
    // Hold NSActivityUserInitiatedAllowingIdleSystemSleep whenever visible,
    // compute_active == 1, or diagnostic capture is active; release App Nap
    // only when occluded/minimized AND compute == 0 AND not running diagnostics.
    BOOL active=self.task.running&&!halted&&(windowVisible||focused||self.sleepActivity!=nil||self.guestComputeActive||self.diagnosticDirectory.length>0);
    NSLock *lock=self.vmActivityLock;
    if(!lock){lock=[NSLock new];self.vmActivityLock=lock;}
    [lock lock];
    if(active&&!self.vmActivity) {
        self.vmActivity=[NSProcessInfo.processInfo beginActivityWithOptions:NSActivityUserInitiatedAllowingIdleSystemSleep
                                                                     reason:@"Running virtual machine"];
    } else if(!active&&self.vmActivity) {
        id token=self.vmActivity;
        self.vmActivity=nil;
        [NSProcessInfo.processInfo endActivity:token];
    }
    [lock unlock];
}
- (void)setGuestComputeActive:(BOOL)guestComputeActive {
    if(_guestComputeActive==guestComputeActive)return;
    _guestComputeActive=guestComputeActive;
    [self updateVMActivity];
}
- (void)setPreparing:(BOOL)value {_preparing=value;[self updateInstallationActivity];}
- (void)setPreparationRequested:(BOOL)value {_preparationRequested=value;[self updateInstallationActivity];}
- (void)setInstallationRequested:(BOOL)value {_installationRequested=value;[self updateInstallationActivity];}
- (void)setCompletionGuestReport:(NSDictionary *)value {_completionGuestReport=value;[self updateInstallationActivity];}
- (instancetype)initWithWindow:(NSWindow *)window {
    if((self=[super initWithWindow:window])) {
        _machineLock=-1;
        _vmActivityLock=[NSLock new];
        _activeFileDrops=[NSMutableDictionary new];
        _bannerQueue=[NSMutableArray new];
        _perfLastCPUPct=-1.0;
        [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(refreshUSBToolbar:) name:@"VIMHostUSBChanged" object:nil];
        [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(machineSettingsChanged:) name:VIMMachineSettingsChanged object:nil];
        [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(applyModernHTTPSNotification:) name:VIMSessionApplyModernHTTPSNotification object:nil];
        [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(applicationDidBecomeActive:) name:NSApplicationDidBecomeActiveNotification object:nil];
        [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(applicationDidResignActive:) name:NSApplicationDidResignActiveNotification object:nil];
        [NSWorkspace.sharedWorkspace.notificationCenter addObserver:self selector:@selector(hostWorkspaceDidWake:) name:NSWorkspaceDidWakeNotification object:nil];
        VIMStartHostUSBNotifications();
    }
    return self;
}
- (void)dealloc {
    [NSNotificationCenter.defaultCenter removeObserver:self];
    [NSWorkspace.sharedWorkspace.notificationCenter removeObserver:self];
}
+ (void)syncPerformanceMonitorForSession:(VIMSession *)session {
    if(!session||!session.machine)return;
    if(!performanceMonitors)performanceMonitors=[NSMutableDictionary dictionary];
    NSString *key=SessionKey(session.machine);
    VIMPerformanceMonitorController *monitor=performanceMonitors[key]?:session.performanceMonitor;
    if(!monitor&&session.task.running) {
        NSString *idleKey=nil;
        VIMPerformanceMonitorController *idleMonitor=nil;
        NSUInteger idleCount=0;
        for(NSString *candKey in performanceMonitors.allKeys) {
            VIMPerformanceMonitorController *cand=performanceMonitors[candKey];
            if(!cand.window.isVisible||cand.window.attachedSheet)continue;
            if([self isRunningMachine:cand.machine])continue;
            idleKey=candKey;
            idleMonitor=cand;
            idleCount++;
        }
        if(idleCount==1&&idleMonitor&&idleKey) {
            VIMSession *prevOwner=sessions[idleKey];
            if(prevOwner.performanceMonitor==idleMonitor)prevOwner.performanceMonitor=nil;
            [performanceMonitors removeObjectForKey:idleKey];
            monitor=idleMonitor;
        }
    }
    if(monitor) {
        performanceMonitors[key]=monitor;
        session.performanceMonitor=monitor;
        [monitor attachToMachine:session.machine dataSource:session];
    }
    [VIMPerformanceMonitorController registerActiveDataSource:session forMachine:session.machine];
}
+ (VIMPerformanceMonitorController *)showPerformanceMonitorForMachine:(VIMMachine *)machine
                                                     relativeToWindow:(nullable NSWindow *)parentWindow {
    NSAssert(NSThread.isMainThread,@"Session UI is main-thread owned");
    if(!performanceMonitors)performanceMonitors=[NSMutableDictionary dictionary];
    NSString *key=SessionKey(machine);
    VIMSession *activeSession=sessions[key];
    VIMMachine *effectiveMachine=activeSession.machine?:machine;
    VIMPerformanceMonitorController *monitor=performanceMonitors[key]?:activeSession.performanceMonitor;
    if(!monitor) {
        monitor=[[VIMPerformanceMonitorController alloc] initWithMachine:effectiveMachine dataSource:activeSession];
    } else {
        [monitor attachToMachine:effectiveMachine dataSource:activeSession];
    }
    performanceMonitors[key]=monitor;
    if(activeSession)activeSession.performanceMonitor=monitor;
    [monitor showMonitorRelativeToWindow:(parentWindow?:activeSession.window)];
    return monitor;
}
+ (void)showMachineWindow:(VIMMachine *)machine {
    NSAssert(NSThread.isMainThread,@"Session UI is main-thread owned");
    if(!sessions)sessions=[NSMutableDictionary dictionary];
    NSString *key=SessionKey(machine);
    VIMSession *session=sessions[key];
    if(!session){session=[[self alloc] initWithWindow:nil];session.machine=machine;sessions[key]=session;[session showStoppedScreen];}
    else if(!session.task.running){session.machine=machine;[session showStoppedScreen];}
    [self syncPerformanceMonitorForSession:session];
    [session showWindow:nil];[session.window makeKeyAndOrderFront:nil];
    [session.displayView updateWindowVisibility];
    [session updateVMActivity];
}
- (void)ensureWindow {
    [self refreshAudioChoices];
    BOOL created=self.window==nil;
    if(created)self.window=[[NSWindow alloc] initWithContentRect:NSMakeRect(0,0,1100,740)
        styleMask:NSWindowStyleMaskTitled|NSWindowStyleMaskClosable|NSWindowStyleMaskMiniaturizable|NSWindowStyleMaskResizable
        backing:NSBackingStoreBuffered defer:NO];
    self.window.releasedWhenClosed=NO;self.window.delegate=self;self.window.windowController=self;self.window.title=self.machine.name;
    self.window.tabbingMode=NSWindowTabbingModeDisallowed;
    // AppKit expands the frame when adding its first toolbar. Install chrome
    // before restoring the saved outer frame, or each new boot grows it again.
    if(created)[self installWindowControls:NO];
    [self.window setFrameAutosaveName:[@"Guest-" stringByAppendingString:(self.machine.configuration[@"Identifier"]?:self.machine.name)]];
    CGFloat minChrome=MAX(0,NSHeight(self.window.frame)-NSHeight(self.window.contentView.frame));
    self.window.minSize=self.machine.windowsGuest?NSMakeSize(800,600+minChrome):NSMakeSize(640,440);
    self.window.acceptsMouseMovedEvents=YES;
    if(created) {
        BOOL restored=[self.window setFrameUsingName:self.window.frameAutosaveName];
        NSScreen *screen=self.window.screen?:NSScreen.mainScreen;
        NSRect available=NSInsetRect(screen.visibleFrame,self.machine.windowsGuest?20:24,self.machine.windowsGuest?20:24);
        CGFloat chrome=NSHeight(self.window.frame)-NSHeight(self.window.contentView.frame);
        NSSize content=self.window.contentView.bounds.size;
        if(!restored) {
            // Standard logical desktop sizes, fitted to usable space (not the
            // physical panel pixels). Leave host Dock/menu bar and room around
            // the window visible. Saved user sizes still take precedence.
            NSSize chosen=self.machine.windowsGuest?
                VIMDefaultWindowsContentSize(screen.visibleFrame.size,chrome):
                VIMDefaultGuestContentSize(screen.visibleFrame.size,chrome);
            [self.window setContentSize:chosen];[self.window center];
        }
        else if(NSWidth(self.window.frame)>NSWidth(available)||NSHeight(self.window.frame)>NSHeight(available)) {
            CGFloat fit=MIN(NSWidth(available)/MAX(1,content.width),
                            (NSHeight(available)-chrome)/MAX(1,content.height));
            [self.window setContentSize:NSMakeSize(floor(content.width*fit),floor(content.height*fit))];
        }
        // A saved frame from a larger/disconnected monitor must remain usable.
        [self.window setFrame:[self.window constrainFrameRect:self.window.frame toScreen:screen] display:NO];
    }
}
- (void)installWindowControls:(BOOL)running {
    VIMSessionBannerAccessoryController *activeBanner=running?self.windowsBannerController:nil;
    if(!running)[self dismissAllWindowsBanners];
    while(self.window.titlebarAccessoryViewControllers.count)[self.window removeTitlebarAccessoryViewControllerAtIndex:0];
    NSToolbar *toolbar=[[NSToolbar alloc] initWithIdentifier:running?@"GuestRunning":@"GuestStopped"];
    toolbar.delegate=self;toolbar.displayMode=NSToolbarDisplayModeIconOnly;toolbar.allowsUserCustomization=NO;
    self.window.toolbar=toolbar;VIMApplyToolbarAppearance(self.window);
    if(activeBanner&&self.windowsBannerController==activeBanner) {
        [self.window addTitlebarAccessoryViewController:activeBanner];
    }
    if((self.window.styleMask&NSWindowStyleMaskFullScreen)&&[NSUserDefaults.standardUserDefaults boolForKey:@"VIMHideMenuBarInFullScreen"]) {
        self.restoreToolbarAfterFullScreen=YES;self.window.toolbar.visible=NO;
    }
}
- (BOOL)deviceToolbarExpanded {
    NSString *key=[@"VIMExpandedToolbar-" stringByAppendingString:SessionKey(self.machine)];
    NSNumber *saved=[NSUserDefaults.standardUserDefaults objectForKey:key];
    return saved?saved.boolValue:YES;
}
- (NSArray<NSToolbarItemIdentifier> *)toolbarDefaultItemIdentifiers:(NSToolbar *)toolbar {
    BOOL runningToolbar=[toolbar.identifier isEqual:@"GuestRunning"];
    if(![self deviceToolbarExpanded])return runningToolbar?
        @[NSToolbarFlexibleSpaceItemIdentifier,@"GuestPause",@"GuestExpand",@"GuestSettings"]:
        @[NSToolbarFlexibleSpaceItemIdentifier,@"GuestExpand",@"GuestSettings"];
    return runningToolbar?
        @[NSToolbarFlexibleSpaceItemIdentifier,@"GuestPause",@"GuestDevices",@"GuestExpand",@"GuestSettings"]:
        @[NSToolbarFlexibleSpaceItemIdentifier,@"GuestDevices",@"GuestExpand",@"GuestSettings"];
}
- (NSArray<NSToolbarItemIdentifier> *)toolbarAllowedItemIdentifiers:(NSToolbar *)toolbar {return [self toolbarDefaultItemIdentifiers:toolbar];}
- (NSToolbarItem *)toolbar:(NSToolbar *)toolbar itemForItemIdentifier:(NSToolbarItemIdentifier)identifier willBeInsertedIntoToolbar:(BOOL)insert {
    NSToolbarItem *item=[self deviceToolbar:toolbar itemForIdentifier:identifier inserted:insert];
    if(@available(macOS 26.0,*))return item;
    // AppKit15 and earlier otherwise size standalone items differently from
    // the same symbols in an expanded item group (notably the Configure gear).
    if(item.image) {
        if([identifier isEqual:@"GuestSettings"]||[identifier isEqual:@"GuestExpand"]||[identifier isEqual:@"GuestPause"]) {
            NSButton *button=VIMToolbarButton(item.image,item.label,item.target,item.action);
            if([identifier isEqual:@"GuestPause"])button.enabled=item.enabled;
            item.view=button;
        }
    }
    return item;
}
- (void)configurePauseToolbarItem:(NSToolbarItem *)item {
    if(!item)return;
    BOOL paused=self.isPaused;
    NSString *title=paused?VIMLocalized(@"session.resume", @"Resume"):VIMLocalized(@"session.pause", @"Pause");
    NSString *tip=paused
        ?(self.machine.windowsGuest?VIMLocalized(@"session.resume-this-vm", @"Resume this virtual machine"):VIMLocalized(@"session.resume-this-mac", @"Resume this virtual machine"))
        :(self.machine.windowsGuest?VIMLocalized(@"session.pause-this-vm", @"Pause this virtual machine"):VIMLocalized(@"session.pause-this-mac", @"Pause this virtual machine"));
    BOOL enabled=self.task.running&&!self.preparing&&!self.startupCoordinationPending&&!self.shutdownRequested&&!self.forceResetRequested&&!self.pauseTransitionPending;
    BOOL appearanceChanged=!item.image||![item.label isEqualToString:title]||![item.toolTip isEqualToString:tip];
    if(appearanceChanged) {
        NSImage *image=[NSImage imageWithSystemSymbolName:paused?@"play.fill":@"pause.fill" accessibilityDescription:title];
        item.label=title;
        item.paletteLabel=title;
        item.toolTip=tip;
        item.image=image;
        if([item.view isKindOfClass:NSButton.class]) {
            NSButton *button=(NSButton *)item.view;
            button.image=VIMToolbarSymbolImage(image);
            button.toolTip=tip;
            button.accessibilityLabel=title;
        }
    }
    if(item.enabled!=enabled)item.enabled=enabled;
    if([item.view isKindOfClass:NSButton.class]) {
        NSButton *button=(NSButton *)item.view;
        if(button.enabled!=enabled)button.enabled=enabled;
    }
}
- (void)updatePauseToolbarItem {
    if(self.pauseToolbarItem)[self configurePauseToolbarItem:self.pauseToolbarItem];
    for(NSToolbarItem *item in self.window.toolbar.items) {
        if([item.itemIdentifier isEqual:@"GuestPause"]) {
            self.pauseToolbarItem=item;
            [self configurePauseToolbarItem:item];
        }
    }
}
- (BOOL)validateToolbarItem:(NSToolbarItem *)item {
    if([item.itemIdentifier isEqual:@"GuestPause"]||item.action==@selector(togglePause:)) {
        [self configurePauseToolbarItem:item];
        return self.task.running&&!self.preparing&&!self.startupCoordinationPending&&!self.shutdownRequested&&!self.forceResetRequested&&!self.pauseTransitionPending;
    }
    if([item.itemIdentifier isEqual:@"GuestMouse"]||item.action==@selector(toggleRelativeMouse:)) {
        return !self.expressInputLocked&&self.task.running&&!self.isPaused&&!self.startupCoordinationPending&&!self.pauseTransitionPending&&!self.preparing&&[self supportsRelativeMouse];
    }
    return YES;
}
- (NSToolbarItem *)deviceToolbar:(NSToolbar *)toolbar itemForIdentifier:(NSToolbarItemIdentifier)identifier inserted:(BOOL)insert {
    if([identifier isEqual:@"GuestDevices"]) {
        NSToolbarItemGroup *group=[[NSToolbarItemGroup alloc] initWithItemIdentifier:identifier];
        group.label=VIMLocalized(@"menu.devices", @"Devices");group.controlRepresentation=NSToolbarItemGroupControlRepresentationExpanded;group.bordered=YES;
        group.selectionMode=NSToolbarItemGroupSelectionModeMomentary;
        NSMutableArray *items=[NSMutableArray new];
        // SDL device selection is currently next-start only. Keep it in Sound
        // settings, not among controls that imply a live device change.
        NSArray *deviceItems=self.machine.windowsGuest?
            @[@"GuestCPU",@"GuestPerformance",@"GuestMouse",@"GuestStats",@"GuestUSB",@"GuestOptical",@"GuestNetwork",@"GuestSharing",@"GuestControls"]:
            @[@"GuestApps",@"GuestCPU",@"GuestPerformance",@"GuestMouse",@"GuestStats",@"GuestUSB",@"GuestOptical",@"GuestNetwork",@"GuestSharing",@"GuestControls"];
        for(NSString *child in deviceItems) {
            if([child isEqual:@"GuestStats"]&&!VIMPerformanceHUDEnabled())continue;
            if([child isEqual:@"GuestMouse"]&&![self supportsRelativeMouse])continue;
            [items addObject:[self toolbar:toolbar itemForItemIdentifier:child willBeInsertedIntoToolbar:NO]];
        }
        group.subitems=items;
        if(@available(macOS 26.0,*))return group;
        group.view=[[VIMDeviceToolbarControl alloc] initWithItems:items];
        NSMenuItem *overflow=[[NSMenuItem alloc] initWithTitle:@"Devices" action:nil keyEquivalent:@""];
        overflow.submenu=[NSMenu new];
        for(NSToolbarItem *child in items) {
            NSMenuItem *entry=[[NSMenuItem alloc] initWithTitle:child.label action:child.action keyEquivalent:@""];
            entry.target=child.target;entry.image=child.image;
            if([child isKindOfClass:NSMenuToolbarItem.class])entry.submenu=((NSMenuToolbarItem *)child).menu;
            [overflow.submenu addItem:entry];
        }
        group.menuFormRepresentation=overflow;return group;
    }
    if([identifier isEqual:@"GuestMouse"]) {
        BOOL relative=self.displayView.relativeMouseMode;
        NSToolbarItem *item=[[NSToolbarItem alloc] initWithItemIdentifier:identifier];
        item.label=relative?VIMLocalized(@"session.relative-mouse", @"Relative Mouse"):VIMLocalized(@"session.tablet-mouse", @"Tablet Mouse");
        item.toolTip=relative?VIMLocalized(@"session.using-a-relative-mouse-for-games-with-their-own-cursor", @"Using a relative mouse, for games with their own cursor or aim. Click to switch back to the tablet pointer for normal use."):
            VIMLocalized(@"session.using-the-absolute-tablet-pointer-for-normal-use-click-to", @"Using the absolute tablet pointer, for normal use. Click to switch to a relative mouse for games (⌘⇧M).");
        item.image=[NSImage imageWithSystemSymbolName:relative?@"computermouse.fill":@"computermouse" accessibilityDescription:item.label];
        item.target=self;item.action=@selector(toggleRelativeMouse:);return item;
    }
    if([identifier isEqual:@"GuestPause"]) {
        NSToolbarItem *item=[[NSToolbarItem alloc] initWithItemIdentifier:identifier];
        item.target=self;item.action=@selector(togglePause:);
        self.pauseToolbarItem=item;
        [self configurePauseToolbarItem:item];
        return item;
    }
    if([identifier isEqual:@"GuestExpand"]) {
        BOOL expanded=[self deviceToolbarExpanded];
        NSToolbarItem *item=[[NSToolbarItem alloc] initWithItemIdentifier:identifier];item.label=expanded?VIMLocalized(@"session.hide-devices", @"Hide Devices"):VIMLocalized(@"session.show-devices", @"Show Devices");item.toolTip=item.label;
        item.image=[NSImage imageWithSystemSymbolName:expanded?@"chevron.left":@"chevron.down" accessibilityDescription:item.label];item.target=self;item.action=@selector(toggleDeviceToolbar:);return item;
    }
    if([identifier isEqual:@"GuestSharing"]&&self.machine.windowsGuest) {
        NSMenuToolbarItem *sharing=[[NSMenuToolbarItem alloc] initWithItemIdentifier:identifier];
        NSString *label=VIMLocalized(@"session.shared-folders", @"Shared Folders");
        sharing.label=label;sharing.toolTip=label;sharing.showsIndicator=NO;
        sharing.image=[NSImage imageWithSystemSymbolName:@"folder.badge.gearshape" accessibilityDescription:label]?:
            [NSImage imageWithSystemSymbolName:@"folder" accessibilityDescription:label];
        sharing.menu=WithToolbarMenuTitle([self deviceMenuForKind:@"SharedFolders"],label);
        return sharing;
    }
    if([identifier isEqual:@"GuestPerformance"]) {
        NSToolbarItem *item=[[NSToolbarItem alloc] initWithItemIdentifier:identifier];
        NSString *label=VIMLocalized(@"session.performance-monitor", @"Performance Monitor");
        item.label=label;
        item.toolTip=[NSString stringWithFormat:@"%@ (⌘⌥P)", label];
        item.image=[NSImage imageWithSystemSymbolName:@"gauge.with.dots.needle.67percent" accessibilityDescription:label]?:
            [NSImage imageWithSystemSymbolName:@"waveform.path.ecg" accessibilityDescription:label];
        item.target=self;item.action=@selector(showPerformanceMonitor:);return item;
    }
    NSDictionary *devices=@{@"GuestApps":@[VIMLocalized(@"menu.download-apps", @"Download Apps…"),@"appstore",@"downloadApps:"],@"GuestStats":@[VIMLocalized(@"menu.performance-hud", @"Performance HUD"),@"speedometer",@"togglePerformanceHUD:"],@"GuestCPU":@[VIMLocalizedLabel(@"CPU & Memory"),@"cpu",@"showCPUSettings:"],@"GuestSharing":@[VIMLocalized(@"session.shared-folders", @"Shared Folders"),@"folder",@"showSharingSettings:"]};
    NSArray *device=devices[identifier];if(device){NSToolbarItem *item=[[NSToolbarItem alloc] initWithItemIdentifier:identifier];item.label=device[0];item.toolTip=device[0];item.image=[identifier isEqual:@"GuestApps"]?VIMAppsSymbolImage():[NSImage imageWithSystemSymbolName:device[1] accessibilityDescription:device[0]];item.target=self;item.action=NSSelectorFromString(device[2]);return item;}
    if([identifier isEqual:@"GuestOptical"]) {
        NSMenuToolbarItem *item=[[NSMenuToolbarItem alloc] initWithItemIdentifier:identifier];item.label=@"CD/DVD";item.toolTip=@"CD/DVD";item.image=[NSImage imageWithSystemSymbolName:@"opticaldisc" accessibilityDescription:nil];
        item.showsIndicator=NO;
        item.menu=WithToolbarMenuTitle([self deviceMenuForKind:@"CD/DVD"],@"CD/DVD");return item;
    }
    if([identifier isEqual:@"GuestNetwork"]||[identifier isEqual:@"GuestAudio"]) {
        BOOL network=[identifier isEqual:@"GuestNetwork"];
        NSMenuToolbarItem *item=[[NSMenuToolbarItem alloc] initWithItemIdentifier:identifier];item.label=VIMLocalizedLabel(network?@"Network":@"Sound");item.toolTip=item.label;
        item.showsIndicator=NO;
        item.image=[NSImage imageWithSystemSymbolName:network?@"network":@"speaker.wave.2" accessibilityDescription:nil];item.menu=WithToolbarMenuTitle([self deviceMenuForKind:network?@"Network":@"Sound Output"],item.label);return item;
    }
    if([identifier isEqual:@"GuestUSB"]) {
        NSMenuToolbarItem *item=[[NSMenuToolbarItem alloc] initWithItemIdentifier:identifier];item.label=@"USB";item.toolTip=VIMLocalized(@"session.connect-usb-devices-to-this-mac", @"Connect USB devices to this Mac");
        item.showsIndicator=NO;
        item.image=VIMSystemSymbolImage(@"cable.connector",@"USB");
        item.menu=WithToolbarMenuTitle([self deviceMenuForKind:@"USB"],@"USB");return item;
    }
    if([identifier isEqual:@"GuestControls"]) {
        NSMenuToolbarItem *controls=[[NSMenuToolbarItem alloc] initWithItemIdentifier:identifier];controls.label=VIMLocalized(@"ui.controls", @"Controls");controls.toolTip=VIMLocalized(@"session.control-this-mac", @"Control this Mac");
        controls.showsIndicator=NO;
        controls.image=[NSImage imageWithSystemSymbolName:@"power" accessibilityDescription:nil];
        NSMenu *menu=[[NSMenu alloc] initWithTitle:VIMLocalized(@"ui.controls", @"Controls")];
        NSString *fwRestartTitle=self.supportsSeaBIOSBootMenu?
            VIMLocalized(@"menu.restart-to-bios-boot-menu", @"Restart to BIOS Boot Menu…"):
            VIMLocalized(@"menu.restart-to-uefi-firmware", @"Restart to UEFI Firmware…");
        NSArray *titles=@[VIMLocalized(@"menu.shut-down", @"Shut Down"),VIMLocalized(@"menu.reset", @"Reset…"),fwRestartTitle,VIMLocalized(@"session.force-stop", @"Force Stop…")];
        NSArray *actions=@[NSStringFromSelector(@selector(shutdown:)),NSStringFromSelector(@selector(resetMachine:)),NSStringFromSelector(@selector(bootToUEFIFirmware:)),NSStringFromSelector(@selector(forceStop:))];
        for(NSUInteger i=0;i<titles.count;i++){NSMenuItem *item=[[NSMenuItem alloc] initWithTitle:titles[i] action:NSSelectorFromString(actions[i]) keyEquivalent:@""];item.target=self;if(item.action==@selector(bootToUEFIFirmware:))item.hidden=!self.supportsFirmwareBootMenu;[menu addItem:item];}
        if([self supportsRelativeMouse]) {
            [menu addItem:NSMenuItem.separatorItem];
            NSMenuItem *relativeMouse=[[NSMenuItem alloc] initWithTitle:VIMLocalized(@"session.relative-mouse-for-games", @"Relative Mouse (for Games)") action:@selector(toggleRelativeMouse:) keyEquivalent:@"m"];
            relativeMouse.keyEquivalentModifierMask=NSEventModifierFlagCommand|NSEventModifierFlagShift;
            relativeMouse.target=self;relativeMouse.state=self.displayView.relativeMouseMode?NSControlStateValueOn:NSControlStateValueOff;[menu addItem:relativeMouse];
        }
        menu.delegate=self;controls.menu=menu;return controls;
    }
    NSToolbarItem *gear=[[NSToolbarItem alloc] initWithItemIdentifier:identifier];gear.label=VIMLocalized(@"ui.configure.label", @"Configure");gear.toolTip=VIMLocalized(@"session.configure-this-mac", @"Configure this Mac");
    gear.image=[NSImage imageWithSystemSymbolName:@"gearshape" accessibilityDescription:nil];gear.target=self;gear.action=@selector(configureMachine:);return gear;
}
- (void)showStoppedScreen {
    [self ensureWindow];[self installWindowControls:NO];self.window.subtitle=@"";
    NSDictionary *editable=self.machine.editableConfiguration;
    if(self.machine.windowsGuest) {
        self.retinaEnabled=VIMWindowsRetinaEnabled(editable);
        self.displayMode=VIMWindowsDisplayMode(editable);
    } else {
        self.displayMode=VIMDisplayMode(editable);self.retinaEnabled=![self.displayMode isEqual:@"scaled"];
    }
    VIMStoppedMacView *content=[[VIMStoppedMacView alloc] initWithMachine:self.machine target:self action:@selector(startAgain:)];
    self.window.contentView=content;
    self.window.minSize=NSMakeSize(440,320);self.window.maxSize=NSMakeSize(100000,100000);
    [self.window makeFirstResponder:content.playButton];
}
+ (NSDictionary *)inspectToolbarForMachine:(VIMMachine *)machine {
    VIMSession *session=sessions[SessionKey(machine)];
    [session.window displayIfNeeded];
    VIMDeviceToolbarControl *control=nil;
    for(NSToolbarItem *item in session.window.toolbar.items)
        if([item.view isKindOfClass:VIMDeviceToolbarControl.class])control=(id)item.view;
    if(!control)return @{@"NativeToolbar":@YES,@"Style":@(session.window.toolbarStyle)};
    NSUInteger menus=0;NSMutableArray *symbols=[NSMutableArray new];
    for(NSToolbarItem *item in control.items) {
        if([item isKindOfClass:NSMenuToolbarItem.class]&&((NSMenuToolbarItem *)item).menu)menus++;
        if(item.image)[symbols addObject:@{@"Item":item.itemIdentifier,@"Size":NSStringFromSize(item.image.size),@"Alignment":NSStringFromRect(item.image.alignmentRect)}];
    }
    BOOL images=VIMSystemSymbolImage(@"cable.connector",nil)&&VIMSystemSymbolImage(@"power.circle",nil);
    return @{@"NativeToolbar":@NO,@"MenusWired":@(menus),@"SymbolFallbacks":@(images),@"Symbols":symbols,
        @"Style":@(session.window.toolbarStyle),@"ControlSize":NSStringFromSize(control.bounds.size),
        @"IntrinsicSize":NSStringFromSize(control.intrinsicContentSize),@"GuestRunning":@(session.task.running)};
}
+ (BOOL)machineSupportsUEFIFirmwareBoot:(VIMMachine *)machine {
    if(!machine||!machine.windowsGuest)return NO;
    NSDictionary *config=machine.editableConfiguration?:machine.configuration;
    return ![VIMWindowsFirmwareMode(config,machine.guest) isEqual:@"bios"];
}
+ (BOOL)machineSupportsSeaBIOSBootMenu:(VIMMachine *)machine {
    if(!machine||!machine.windowsGuest)return NO;
    return ![self machineSupportsUEFIFirmwareBoot:machine];
}
+ (BOOL)machineSupportsFirmwareBootMenu:(VIMMachine *)machine {
    return [self machineSupportsUEFIFirmwareBoot:machine]||[self machineSupportsSeaBIOSBootMenu:machine];
}
- (BOOL)supportsUEFIFirmwareBoot {
    return [self.class machineSupportsUEFIFirmwareBoot:self.machine];
}
- (BOOL)supportsSeaBIOSBootMenu {
    return [self.class machineSupportsSeaBIOSBootMenu:self.machine];
}
- (BOOL)supportsFirmwareBootMenu {
    return [self.class machineSupportsFirmwareBootMenu:self.machine];
}
+ (BOOL)openMachine:(VIMMachine *)machine error:(NSError **)error {
    return [self openMachine:machine bootToFirmware:NO error:error];
}
+ (BOOL)openMachine:(VIMMachine *)machine bootToFirmware:(BOOL)bootToFirmware error:(NSError **)error {
    return [self openMachine:machine bootToFirmware:bootToFirmware preservedUSBDevices:nil error:error];
}
+ (BOOL)openMachine:(VIMMachine *)machine bootToFirmware:(BOOL)bootToFirmware preservedUSBDevices:(NSArray<NSDictionary *> *)preservedUSBDevices error:(NSError **)error {
    return [self requestMachine:machine operation:VIMBootStart bootToFirmware:bootToFirmware preservedUSBDevices:preservedUSBDevices error:error];
}
+ (BOOL)openMachine:(VIMMachine *)machine
     bootToFirmware:(BOOL)bootToFirmware
   extraEnvironment:(nullable NSDictionary<NSString *, NSString *> *)extraEnvironment
              error:(NSError **)error {
    if(extraEnvironment.count&&!VIMGuestRequiresPVGHostSupport(machine.guest)) {
        if(!VIMSessionCanStartPackage(machine.URL,error))return NO;
        return [self openMachineAfterHostCheck:machine bootToFirmware:bootToFirmware extraEnvironment:extraEnvironment forceDXMT:NO preservedUSBDevices:nil error:error];
    }
    return [self openMachine:machine bootToFirmware:bootToFirmware error:error];
}
+ (void)startMachineToBootMenu:(VIMMachine *)machine {
    NSAssert(NSThread.isMainThread,@"Session UI is main-thread owned");
    if(!machine)return;
    NSError *error=nil;
    if(![self openMachine:machine bootToFirmware:YES error:&error]&&error)
        VIMPresentError(error,sessions[SessionKey(machine)].window?:NSApp.mainWindow);
}
+ (BOOL)prepareMachine:(VIMMachine *)machine error:(NSError **)error {
    return [self requestMachine:machine operation:VIMBootPrepare bootToFirmware:NO error:error];
}
+ (BOOL)installMachine:(VIMMachine *)machine error:(NSError **)error {
    return [self requestMachine:machine operation:VIMBootInstall bootToFirmware:NO error:error];
}
+ (BOOL)repairMachine:(VIMMachine *)machine error:(NSError **)error {
    return [self requestMachine:machine operation:VIMBootRepair bootToFirmware:NO error:error];
}
+ (BOOL)performBootOperation:(VIMBootOperation)operation machine:(VIMMachine *)machine error:(NSError **)error {
    return [self performBootOperation:operation machine:machine forceDXMT:NO bootToFirmware:NO error:error];
}
+ (BOOL)performBootOperation:(VIMBootOperation)operation machine:(VIMMachine *)machine forceDXMT:(BOOL)forceDXMT bootToFirmware:(BOOL)bootToFirmware error:(NSError **)error {
    return [self performBootOperation:operation machine:machine forceDXMT:forceDXMT bootToFirmware:bootToFirmware preservedUSBDevices:nil error:error];
}
+ (BOOL)performBootOperation:(VIMBootOperation)operation machine:(VIMMachine *)machine forceDXMT:(BOOL)forceDXMT bootToFirmware:(BOOL)bootToFirmware preservedUSBDevices:(NSArray<NSDictionary *> *)preservedUSBDevices error:(NSError **)error {
    if(!VIMSessionCanStartPackage(machine.URL,error))return NO;
    switch(operation) {
        case VIMBootStart:return [self openMachineAfterHostCheck:machine bootToFirmware:bootToFirmware extraEnvironment:nil forceDXMT:forceDXMT preservedUSBDevices:preservedUSBDevices error:error];
        case VIMBootPrepare:return [self prepareMachineAfterHostCheck:machine error:error];
        case VIMBootInstall:return [self installMachineAfterHostCheck:machine error:error];
        case VIMBootRepair:return [self repairMachineAfterHostCheck:machine error:error];
    }
    return NO;
}
+ (BOOL)requestMachine:(VIMMachine *)machine operation:(VIMBootOperation)operation bootToFirmware:(BOOL)bootToFirmware error:(NSError **)error {
    return [self requestMachine:machine operation:operation bootToFirmware:bootToFirmware preservedUSBDevices:nil error:error];
}
+ (BOOL)requestMachine:(VIMMachine *)machine operation:(VIMBootOperation)operation bootToFirmware:(BOOL)bootToFirmware preservedUSBDevices:(NSArray<NSDictionary *> *)preservedUSBDevices error:(NSError **)error {
    NSAssert(NSThread.isMainThread,@"Session UI is main-thread owned");
    if(machine.windowsGuest) {
        VIMSession *existing=sessions[SessionKey(machine)];
        if(!existing.task.running&&!existing.networkStarting) {
            NSDictionary *environment=NSProcessInfo.processInfo.environment;
            NSString *gpuPref=VIMResolveWindowsGPU(machine.configuration,environment,error);
            if(!gpuPref)return NO;
            if([gpuPref isEqual:@"virtio-gpu"]) {
                BOOL explicitOverride=NO;
                NSError *backendError=nil;
                NSString *requestedBackend=VIMResolveRequestedNeptuneBackend(machine.configuration,environment,&explicitOverride,&backendError);
                if(!requestedBackend) {
                    NSString *msg=backendError.localizedDescription?:@"Invalid Neptune backend.";
                    fprintf(stderr,"[ChimeraVM] %s\n",msg.UTF8String);
                    if(error)*error=backendError?:VIMSessionError(msg);
                    return NO;
                }
                if([requestedBackend isEqual:@"d3dmetal"]) {
                    NSString *frameworkPath=[VIMD3DMetalManager resolvedFrameworkPathForEnvironment:NSProcessInfo.processInfo.environment];
                    VIMD3DMetalValidationResult *validation=[VIMD3DMetalManager validateFrameworkAtPath:frameworkPath];
                    NSString *bridgeLib=[VIMD3DMetalManager bundledD3DMetalNativeLibraryPath];
                    NSString *selfTestFailure=[VIMD3DMetalManager lastSelfTestFailureForFrameworkAtPath:frameworkPath];
                    if(!validation.valid||!bridgeLib.length||selfTestFailure.length) {
                        NSString *reason=!validation.valid
                            ?(validation.failureReason?:VIMLocalized(@"d3dmetal.error.invalid-framework", @"The selected D3DMetal.framework is not compatible."))
                            :selfTestFailure?:VIMLocalized(@"d3dmetal.selftest.missing-bridge", @"Built-in libd3dmetal-native.dylib bridge library was not found in this app build.");
                        if(VIMNeptuneLaunchIsAutomated(explicitOverride)) {
                            fprintf(stderr,"[ChimeraVM] D3DMetal launch failed: %s\n",reason.UTF8String);
                            if(error)*error=VIMSessionError(reason);
                            return NO;
                        }
                        NSWindow *window=existing.window?:NSApp.mainWindow;
                        NSAlert *alert=[NSAlert new];
                        alert.alertStyle=NSAlertStyleWarning;
                        alert.messageText=VIMLocalized(@"d3dmetal.fallback.alert-title", @"Apple D3DMetal Is Not Ready");
                        alert.informativeText=[NSString stringWithFormat:VIMLocalized(@"d3dmetal.fallback.alert-detail", @"%@\n\nOpen D3DMetal Setup to configure it, or continue with built-in DXMT."),reason];
                        [alert addButtonWithTitle:VIMLocalized(@"d3dmetal.fallback.open-setup", @"Open D3DMetal Setup…")];
                        [alert addButtonWithTitle:VIMLocalized(@"d3dmetal.fallback.continue-dxmt", @"Continue with Built-in DXMT")];
                        [alert addButtonWithTitle:VIMLocalized(@"common.cancel", @"Cancel")];
                        VIMPresentAlert(alert,window,^(NSModalResponse response){
                            if(response==NSAlertFirstButtonReturn) {
                                [VIMD3DMetalSetupWindow showFromWindow:window];
                            } else if(response==NSAlertSecondButtonReturn) {
                                NSError *failure=nil;
                                if(![self performBootOperation:operation machine:machine forceDXMT:YES bootToFirmware:bootToFirmware preservedUSBDevices:preservedUSBDevices error:&failure])
                                    VIMPresentError(failure,window);
                            }
                        });
                        return YES;
                    }
                }
            }
        }
    }
    if(!VIMGuestRequiresPVGHostSupport(machine.guest))
        return [self performBootOperation:operation machine:machine forceDXMT:NO bootToFirmware:bootToFirmware preservedUSBDevices:preservedUSBDevices error:error];
    NSString *notice=VIMHostUpdateNoticeForGuest(NSProcessInfo.processInfo.operatingSystemVersion,machine.guest);
    if(notice){VIMPresentHostUpdateRequiredAlert(notice,sessions[SessionKey(machine)].window?:NSApp.mainWindow);return YES;}
#if defined(__arm64__)
    NSString *key=SessionKey(machine);
    // Focusing an already running VM is not a new boot. Every actual start,
    // including installer VGA and automatic restarts, must pass a fresh probe.
    VIMSession *existing=sessions[key];
    if(existing.task.running||existing.networkStarting)
        return [self performBootOperation:operation machine:machine forceDXMT:NO bootToFirmware:bootToFirmware preservedUSBDevices:preservedUSBDevices error:error];
    if(pendingRosettaStarts[key])return YES;
    if(!pendingRosettaStarts)pendingRosettaStarts=[NSMutableDictionary new];
    NSUUID *request=NSUUID.UUID;pendingRosettaStarts[key]=request;
    VIMCheckRosettaForPVG(^(BOOL missing,NSError *failure){
        if(![pendingRosettaStarts[key] isEqual:request])return; // quit/stop cancelled it
        [pendingRosettaStarts removeObjectForKey:key];
        NSWindow *window=sessions[key].window?:NSApp.mainWindow;
        if(failure){VIMPresentError(failure,window);return;}
        if(missing){VIMPresentRosettaRequiredAlert(window,NO);return;}
        // No disk lock, network helper, QEMU process or install transaction is
        // touched until actual Intel execution succeeds. Never retry after an
        // alert: the user starts again after completing Apple's installation.
        if(![self performBootOperation:operation machine:machine forceDXMT:NO bootToFirmware:bootToFirmware preservedUSBDevices:preservedUSBDevices error:&failure])VIMPresentError(failure,window);
    });
    return YES; // asynchronous start request accepted, not a running-VM claim
#else
    return [self performBootOperation:operation machine:machine forceDXMT:NO bootToFirmware:bootToFirmware preservedUSBDevices:preservedUSBDevices error:error];
#endif
}
+ (BOOL)openMachineAfterHostCheck:(VIMMachine *)machine error:(NSError **)error {
    return [self openMachineAfterHostCheck:machine bootToFirmware:NO extraEnvironment:nil forceDXMT:NO preservedUSBDevices:nil error:error];
}
+ (BOOL)openMachineAfterHostCheck:(VIMMachine *)machine
                   bootToFirmware:(BOOL)bootToFirmware
                 extraEnvironment:(nullable NSDictionary<NSString *, NSString *> *)extraEnvironment
                       forceDXMT:(BOOL)forceDXMT
              preservedUSBDevices:(NSArray<NSDictionary *> *)preservedUSBDevices
                            error:(NSError **)error {
    NSAssert(NSThread.isMainThread,@"Session UI is main-thread owned");
    if(!sessions)sessions=[NSMutableDictionary dictionary];
    NSString *key=SessionKey(machine);
    VIMSession *existing=sessions[key];
    if(existing.task.running||existing.networkStarting) {
        [existing showWindow:nil];
        if(VIMLaunchedInBackground())[existing.window orderBack:nil];
        else [existing.window makeKeyAndOrderFront:nil];
        return YES;
    }
    if(![machine prepareConfigurationForLaunch:error])return NO;
    machine=[VIMMachine loadURL:machine.URL error:error];if(!machine)return NO;
    if(![machine.configuration[@"Identifier"] isEqual:key])return VIMLaunchIdentityChanged(error);
    NSError *cleanupError=nil;
    [machine retryInstallerCleanup:&cleanupError];
    // Cleanup may have retired routing even when deletion failed. Reload before
    // constructing arguments so a stale library model cannot remount the ISO.
    machine=[VIMMachine loadURL:machine.URL error:error];if(!machine)return NO;
    if(![machine.configuration[@"Identifier"] isEqual:key])return VIMLaunchIdentityChanged(error);
    // Each boot owns fresh asynchronous transports; transfer the native window
    // and rebind any open Performance Monitor controller to the new session.
    if(!performanceMonitors)performanceMonitors=[NSMutableDictionary dictionary];
    if(existing.performanceMonitor&&!performanceMonitors[key])performanceMonitors[key]=existing.performanceMonitor;
    VIMSession *session=[[self alloc] initWithWindow:existing.window];session.machine=machine;
    session.bootToFirmwareOnStart=bootToFirmware&&[self machineSupportsFirmwareBootMenu:machine];
    session.debugLaunchEnvironment=extraEnvironment.count?[extraEnvironment copy]:nil;
    session.forceDXMTFallback=forceDXMT;
    session.preservedUSBDevices=[preservedUSBDevices copy];
    if(![VIMNetworkMode(machine.configuration) isEqual:@"shared"]) {
        session.networkClient=[VIMNetworkClient new];session.networkStarting=YES;
        if(existing){existing.window=nil;existing.performanceMonitor=nil;}
        sessions[key]=session;
        VIMExpressInstallState *pendingExpress=machine.windowsGuest
            ?[VIMExpressInstallState loadForMachineURL:machine.URL configuration:machine.configuration]:nil;
        if(pendingExpress&&pendingExpress.shouldShowOverlay) {
            session.expressState=pendingExpress;
            [session showExpressStartingScreen];
        } else {
            [session showStoppedScreen];
        }
        [self syncPerformanceMonitorForSession:session];
        NSString *bridge=machine.configuration[@"BridgeInterface"];
        if(!bridge.length)bridge=VIMNetworkDefaultBridge()?:@"";
        [session.networkClient startMode:VIMNetworkMode(machine.configuration) bridge:bridge completion:^(NSError *failure){
            if(!session.networkStarting)return;session.networkStarting=NO;
            if(!failure&&[session launch:&failure])return;
            [session cleanUp];[session showStoppedScreen];if(failure)VIMPresentError(failure,session.window);
        }];return YES;
    }
    if(![session launch:error]){if(existing){[session showStoppedScreen];[self syncPerformanceMonitorForSession:existing];}return NO;}
    if(existing){existing.window=nil;existing.performanceMonitor=nil;session.window.windowController=session;session.window.delegate=session;}
    if(cleanupError) {
        session.guestStatus.stringValue=[NSString stringWithFormat:VIMLocalized(@"session.installer-cleanup-pending", @"Installer cleanup pending: %@"),cleanupError.localizedDescription];
        [session.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] Cleanup retry: %@\n",cleanupError.localizedDescription] dataUsingEncoding:NSUTF8StringEncoding]];
    }
    sessions[key]=session;
    [self syncPerformanceMonitorForSession:session];
    NSMutableDictionary *opened=[[NSUserDefaults.standardUserDefaults dictionaryForKey:@"VIMLastOpened"] mutableCopy]?:[NSMutableDictionary dictionary];opened[SessionKey(machine)]=NSDate.date;[NSUserDefaults.standardUserDefaults setObject:opened forKey:@"VIMLastOpened"];
    [NSNotificationCenter.defaultCenter postNotificationName:@"VIMLibraryChanged" object:nil];return YES;
}
+ (nullable VIMSession *)debugFindRunningSessionForQuery:(NSString *)query {
    if(!query.length)return nil;
    for(VIMSession *s in sessions.allValues) {
        if(!s.task.running)continue;
        NSString *ident=s.debugSessionID?:s.machine.configuration[@"Identifier"];
        if([ident isEqualToString:query]||[s.machine.name isEqualToString:query]||
           [s.machine.URL.URLByStandardizingPath.path isEqualToString:query])return s;
    }
    for(VIMSession *s in sessions.allValues) {
        if(!s.task.running)continue;
        if([s.machine.name.lowercaseString isEqualToString:query.lowercaseString])return s;
    }
    return nil;
}
- (NSDictionary *)debugSnapshotDictionary {
    NSString *ident=self.debugSessionID?:(self.machine.configuration[@"Identifier"]?:self.machine.name);
    NSMutableDictionary *snap=[@{
        @"id":ident?:@"",
        @"name":self.machine.name?:@"",
        @"guest":self.machine.guest?:@"",
        @"pid":@(self.task.running?self.task.processIdentifier:0),
        @"vm_bundle":self.machine.URL.URLByStandardizingPath.path?:@"",
        @"qmp_socket":self.debugQMPPath?:@"",
        @"session_log":[self.machine.URL.path stringByAppendingPathComponent:@"State/session.log"]?:@"",
        @"serial_log":[self.machine.URL.path stringByAppendingPathComponent:@"State/serial.log"]?:@"",
        @"guest_ips":self.guestIPAddresses?:@[],
        @"vmtools_connected":@(self.vmwareTools.connected),
        @"tclo_apps":self.vmwareTools.identifiedTCLOApps?:@[],
        @"display_scale_percent":@(self.vmwareTools.lastAppliedDisplayScalePercent),
        @"windows_gpu":self.launchedWindowsGPU?:@"",
        @"virtio_dx_backend":self.launchedVirtIOGPUBackend?:@"",
        @"virtio_tclo_resize":@(self.launchedVirtIOTCLOResize),
        @"vmtools_resolution_capable":@(self.vmwareTools.guestResolutionCapable),
        @"dse_compat":self.launchedDriverSignatureCompat?:@"",
        @"tpm_enabled":@(self.tpmDeviceAttached),
        @"app_socket":VIMDebugServer.sharedServer.socketPath?:@"",
    } mutableCopy];
    if(self.debugQGAPath.length)snap[@"qga_socket"]=self.debugQGAPath;
    if(self.precisionTouchpad)snap[@"precision_touchpad"]=[self.precisionTouchpad diagnosticSnapshot];
    return snap;
}
- (void)publishDebugSessionSnapshot {
    if(!self.task.running||!self.debugSessionID.length)return;
    [VIMDebugServer.sharedServer publishSessionSnapshot:[self debugSnapshotDictionary]];
}
+ (NSArray<NSDictionary *> *)debugSessionSnapshots {
    NSMutableArray<NSDictionary *> *out=[NSMutableArray array];
    for(VIMSession *s in sessions.allValues) {
        if(s.task.running)[out addObject:[s debugSnapshotDictionary]];
    }
    return out;
}
+ (void)debugTestPrecisionTouchpadForMachineQuery:(NSString *)query
                                           deltaY:(int)deltaY
                                            steps:(NSUInteger)steps
                                       completion:(void (^)(NSDictionary *result))completion {
    VIMSession *session=[self debugFindRunningSessionForQuery:query];
    if(!session) {
        completion(@{@"ok":@NO,@"error":@"vm_not_running"});return;
    }
    if(!session.precisionTouchpad) {
        completion(@{@"ok":@NO,@"error":@"precision_touchpad_not_attached"});return;
    }
    [session.precisionTouchpad sendSyntheticTwoFingerScrollDeltaY:deltaY steps:steps completion:completion];
}
+ (void)debugCaptureScreenshotForMachineQuery:(NSString *)query
                                       toPath:(nullable NSString *)outPath
                                   completion:(void (^)(NSDictionary *result))completion {
    VIMSession *session=[self debugFindRunningSessionForQuery:query];
    if(!session) {
        completion(@{@"ok":@NO,@"error":@"vm_not_running"});return;
    }
    if(!session.displayView) {
        completion(@{@"ok":@NO,@"error":@"display_view_unavailable"});return;
    }
    CGSize guestSize=session.displayView.currentGuestPixelSize;
    NSDictionary *perf=[session.displayView livePerformanceSnapshot]?:@{};
    NSString *dest=outPath.length?outPath:[NSTemporaryDirectory() stringByAppendingPathComponent:
        [NSString stringWithFormat:@"chimeravm-shot-%@.png",NSUUID.UUID.UUIDString]];
    [session.displayView capturePNG:^(NSData *png) {
        if(!png.length) {
            completion(@{@"ok":@NO,@"error":@"no_metal_frame_yet_use_qmp_screendump",@"qmp_socket":session.debugQMPPath?:@""});
            return;
        }
        NSError *writeErr=nil;
        if(![png writeToFile:dest options:NSDataWritingAtomic error:&writeErr]) {
            completion(@{@"ok":@NO,@"error":writeErr.localizedDescription?:@"write_failed"});
            return;
        }
        completion(@{
            @"ok":@YES,
            @"path":dest,
            @"bytes":@(png.length),
            @"width":@((NSInteger)guestSize.width),
            @"height":@((NSInteger)guestSize.height),
            @"perf":perf,
        });
    }];
}
+ (void)debugShowPerformanceMonitorForMachineQuery:(NSString *)query
                                               tab:(nullable NSString *)tabName
                                            toPath:(nullable NSString *)outPath
                                        completion:(void (^)(NSDictionary *result))completion {
    VIMSession *session=[self debugFindRunningSessionForQuery:query];
    if(!session) {
        for(VIMSession *s in sessions.allValues) {
            if([s.machine.name isEqualToString:query]||[s.machine.configuration[@"Identifier"] isEqualToString:query]) {
                session=s;break;
            }
        }
    }
    if(!session) {
        completion(@{@"ok":@NO,@"error":@"vm_session_not_open"});return;
    }
    [session showPerformanceMonitor:nil];
    if([tabName isEqualToString:@"processes"]) {
        [session.performanceMonitor selectBottomTab:0];
    } else if([tabName isEqualToString:@"priority"]) {
        [session.performanceMonitor selectBottomTab:1];
    }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,(int64_t)(1.2*NSEC_PER_SEC)),dispatch_get_main_queue(),^{
        NSData *png=[session.performanceMonitor captureWindowPNGData];
        if(!png.length) {
            completion(@{@"ok":@NO,@"error":@"perf_window_capture_failed"});return;
        }
        NSString *dest=outPath.length?outPath:[NSTemporaryDirectory() stringByAppendingPathComponent:
            [NSString stringWithFormat:@"chimeravm-perf-%@.png",NSUUID.UUID.UUIDString]];
        NSError *writeErr=nil;
        if(![png writeToFile:dest options:NSDataWritingAtomic error:&writeErr]) {
            completion(@{@"ok":@NO,@"error":writeErr.localizedDescription?:@"write_failed"});return;
        }
        completion(@{@"ok":@YES,@"path":dest,@"bytes":@(png.length),@"snapshot":[session performanceMonitorSnapshot]});
    });
}
+ (void)debugSendTCLOForMachineQuery:(NSString *)query
                                 app:(NSString *)app
                             payload:(NSData *)payload
                             timeout:(NSTimeInterval)timeout
                          completion:(void (^)(NSDictionary *result))completion {
    VIMSession *session=[self debugFindRunningSessionForQuery:query];
    if(!session) {
        completion(@{@"ok":@NO,@"error":@"vm_not_running"});return;
    }
    if(!session.vmwareTools) {
        completion(@{@"ok":@NO,@"error":@"vmware_tools_not_enabled_for_vm"});return;
    }
    [session.vmwareTools sendTCLOCommand:payload toApp:app timeout:timeout completion:^(NSData *reply, NSError *error) {
        if(error) {
            completion(@{@"ok":@NO,@"error":error.localizedDescription?:@"tclo_failed"});return;
        }
        NSString *b64=[reply base64EncodedStringWithOptions:0]?:@"";
        NSString *utf8=reply.length?([[NSString alloc] initWithData:reply encoding:NSUTF8StringEncoding]?:@""):@"";
        completion(@{@"ok":@YES,@"reply_b64":b64,@"reply_utf8":utf8,@"bytes":@(reply.length)});
    }];
}
+ (BOOL)hasRunningMachines {
    for(VIMSession *session in sessions.allValues)if(session.task.running||session.networkStarting)return YES;
    return NO;
}
+ (BOOL)isRunningMachine:(VIMMachine *)machine {
    return sessions[SessionKey(machine)].task.running;
}
+ (BOOL)isPausedMachine:(VIMMachine *)machine {
    VIMSession *session=sessions[SessionKey(machine)];
    return session.task.running&&session.isPaused;
}
+ (void)togglePauseForMachine:(VIMMachine *)machine {
    VIMSession *session=sessions[SessionKey(machine)];
    [session togglePause:nil];
}
+ (void)enableGuestRemoteLogin:(VIMMachine *)machine completion:(void (^)(NSError *))completion {
    VIMSession *session=sessions[SessionKey(machine)];
    if(!session.task.running||session.preparing||session.guestPending||session.diagnosticPending||session.preparationRequested) {
        completion(VIMSessionError(VIMLocalized(@"session.start-this-mac-and-wait-for-setup-to-finish-then", @"Start this Mac and wait for setup to finish, then try again. You can also enable Remote Login in the virtual Mac’s Sharing preferences.")));return;
    }
    session.guestPending=YES;
    void (^finish)(NSError *)=^(NSError *error){
        session.guestPending=NO;
        // The one-shot readiness timer may have fired while this user action
        // owned the agent. Resume the production loop, including verification.
        [session refreshGuestStatus];completion(error);
    };
    [session.guestAgent connectWithCompletion:^(NSError *error){
        if(error){finish(error);return;}
        [session.guestAgent runExecutable:@"/usr/sbin/systemsetup" arguments:@[@"-setremotelogin",@"on"] timeout:30 completion:^(NSDictionary *result,NSError *failure){
            if(failure||![result[@"exitcode"] isEqual:@0]) {
                finish(failure?:VIMSessionError(VIMLocalized(@"session.macos-could-not-enable-remote-login-automatically-in-the-virtual", @"macOS could not enable Remote Login automatically. In the virtual Mac, open System Preferences → Sharing and select Remote Login.")));return;
            }
            // systemsetup can print an authorization failure yet exit zero.
            // Confirm the actual setting rather than trusting its exit code.
            [session.guestAgent runExecutable:@"/usr/sbin/systemsetup" arguments:@[@"-getremotelogin"] timeout:15 completion:^(NSDictionary *check,NSError *checkError){
                NSString *text=[[NSString alloc] initWithData:check[@"stdout"]?:NSData.data encoding:NSUTF8StringEncoding];
                BOOL enabled=[check[@"exitcode"] isEqual:@0]&&text.length&&[text rangeOfString:@"Remote Login: On"].location!=NSNotFound;
                finish(checkError?:(!enabled?VIMSessionError(VIMLocalized(@"session.remote-login-is-still-off-enable-it-in-the-virtual", @"Remote Login is still off. Enable it in the virtual Mac’s System Preferences → Sharing; macOS may require your approval there.")):nil));
            }];
        }];
    }];
}
+ (NSString *)statusForMachine:(VIMMachine *)machine {
    VIMSession *session=sessions[SessionKey(machine)];
    BOOL windowsExpress=machine.isWindowsExpressInstalling;
    if(session.task.running) {
        if([session.lastRunState isEqual:@"suspended"])return VIMLocalized(@"session.sleeping", @"Sleeping");
        if([session.lastRunState isEqual:@"paused"])return VIMLocalized(@"session.paused", @"Paused");
        if(windowsExpress)return VIMLocalized(@"session.installing-windows", @"Installing Windows");
        BOOL installing=machine.preMetalGuest?![machine.configuration[@"InstallState"]?:@"installed" isEqual:@"installed"]:machine.requiresInstallerDisplay;
        return installing?VIMLocalized(@"session.installing-macos", @"Installing macOS"):VIMLocalized(@"session.running", @"Running");
    }
    if(windowsExpress)return VIMLocalized(@"session.installation-in-progress", @"Installation in progress");
    BOOL installing=machine.preMetalGuest?![machine.configuration[@"InstallState"]?:@"installed" isEqual:@"installed"]:machine.requiresInstallerDisplay;
    return installing?VIMLocalized(@"session.installation-in-progress", @"Installation in progress"):VIMLocalized(@"session.shut-down", @"Shut down");
}
+ (void)openGuestPreferences:(NSString *)pane machine:(VIMMachine *)machine completion:(void (^)(NSError *))completion {
    VIMSession *session=sessions[SessionKey(machine)];
    if(!session.task.running||session.preparing||session.guestPending||session.diagnosticPending||session.preparationRequested) {
        completion(VIMSessionError(VIMLocalized(@"session.start-this-mac-sign-in-and-wait-for-setup-to", @"Start this Mac, sign in and wait for setup to finish, then try again. You can also open System Preferences inside the virtual Mac.")));return;
    }
    session.guestPending=YES;
    void (^finish)(NSError *)=^(NSError *error){session.guestPending=NO;[session refreshGuestStatus];completion(error);};
    [session.guestAgent connectWithCompletion:^(NSError *error){
        if(error){finish(error);return;}
        [session.guestAgent openPreferencesPane:pane completion:finish];
    }];
}
+ (void)openHostConnection:(NSURL *)URL inMachine:(VIMMachine *)machine completion:(void (^)(NSError *))completion {
    VIMSession *session=sessions[SessionKey(machine)];
    if(!session.task.running){completion(VIMSessionError(VIMLocalized(@"session.start-the-virtual-mac-and-sign-in-to-its-desktop", @"Start the virtual Mac and sign in to its desktop, then try again.")));return;}
    NSString *host=[self networkDetailsForMachine:machine][@"HostAddress"];
    if(!host.length||![URL.host isEqual:host]){completion(VIMSessionError(VIMLocalized(@"session.this-mac-s-network-address-changed-reopen-file-sharing-or", @"This Mac’s network address changed. Reopen File Sharing or Remote Login and try again.")));return;}
    if(session.pendingHostConnectionURL){completion(VIMSessionError(VIMLocalized(@"session.a-connection-is-already-waiting-to-open-in-this-virtual", @"A connection is already waiting to open in this virtual Mac.")));return;}
    session.pendingHostConnectionURL=URL;session.pendingHostConnectionCompletion=completion;
    [session servicePendingHostConnection];
}
- (void)servicePendingHostConnection {
    if(!self.pendingHostConnectionURL||!self.task.running||self.preparing||self.guestPending||self.diagnosticPending||
       self.preparationRequested||self.bootPolicyPending||self.clipboardPending||
       [@[@"paused",@"suspended"] containsObject:self.lastRunState])return;
    NSURL *URL=self.pendingHostConnectionURL;void (^completion)(NSError *)=self.pendingHostConnectionCompletion;
    self.pendingHostConnectionURL=nil;self.pendingHostConnectionCompletion=nil;
    NSString *host=[VIMSession networkDetailsForMachine:self.machine][@"HostAddress"];
    if(!host.length||![URL.host isEqual:host]){
        completion(VIMSessionError(VIMLocalized(@"session.this-mac-s-network-address-changed-reopen-file-sharing-or", @"This Mac’s network address changed. Reopen File Sharing or Remote Login and try again.")));return;
    }
    self.guestPending=YES;
    void (^finish)(NSError *)=^(NSError *error){self.guestPending=NO;[self refreshGuestStatus];completion(error);};
    [self.guestAgent connectWithCompletion:^(NSError *error){if(error){finish(error);return;}[self.guestAgent openHostConnection:URL completion:finish];}];
}
+ (BOOL)prepareMachineAfterHostCheck:(VIMMachine *)machine error:(NSError **)error {
    if(!VIMIsModernGuest(machine.guest)) {
        if(error)*error=VIMSessionError(VIMLocalized(@"session.guest-preparation-supports-mojave-catalina-and-big-sur", @"Guest preparation supports Mojave, Catalina and Big Sur."));return NO;
    }
    if(![self openMachineAfterHostCheck:machine error:error])return NO;
    VIMSession *session=sessions[SessionKey(machine)];
    if(session.preparing||session.preparationRequested){if(error)*error=VIMSessionError(VIMLocalized(@"session.guest-preparation-is-already-active", @"Guest preparation is already active."));return NO;}
    session.preparationRequested=YES;[session refreshGuestStatus];return YES;
}
+ (void)stopAll { [pendingRosettaStarts removeAllObjects];for(VIMSession *session in sessions.allValues){if(session.networkStarting){[session cleanUp];[session showStoppedScreen];}if(session.task.running){session.forceResetRequested=NO;session.relaunchToFirmware=NO;session.relaunchForGraphics=NO;session.relaunchForGuestReboot=NO;session.shutdownRequested=YES;VIMForceTerminateTask(session.task);}} }
+ (NSArray<NSString *> *)runningMachineNames {
    NSMutableArray *names=[NSMutableArray array];for(VIMSession *session in sessions.allValues)if(session.task.running)[names addObject:session.machine.name];return names;
}
+ (void)requestShutdownAll {
    [pendingRosettaStarts removeAllObjects];
    for(VIMSession *session in sessions.allValues)if(session.networkStarting){[session cleanUp];[session showStoppedScreen];}
    for(VIMSession *session in sessions.allValues)if(session.task.running&&!session.preparing&&!session.relaunchForGraphics)[session shutdown:self];
}
+ (BOOL)installMachineAfterHostCheck:(VIMMachine *)machine error:(NSError **)error {
    if(machine.preMetalGuest) {
        // The native installer/bootstrap coordinator is created by launch.
        // Do not send these guests through the newer PVG preparation agent.
        if([machine.configuration[@"InstallState"] isEqual:@"installed"]) {
            if(error)*error=VIMSessionError(VIMLocalized(@"session.this-mac-is-already-installed-start-it-to-check-and", @"This Mac is already installed. Start it to check and repair its graphics support automatically."));return NO;
        }
        return [self openMachineAfterHostCheck:machine error:error];
    }
    NSURL *journal=[machine.URL URLByAppendingPathComponent:@"State/GuestInstallation.plist"];
    if([NSFileManager.defaultManager fileExistsAtPath:journal.path]) {
        if(error)*error=VIMSessionError(VIMLocalized(@"session.an-installation-record-already-exists-check-its-saved-outcome-before", @"An installation record already exists. Check its saved outcome before starting another installation."));return NO;
    }
    if(![self prepareMachineAfterHostCheck:machine error:error])return NO;
    sessions[SessionKey(machine)].installationRequested=YES;
    return YES;
}
+ (BOOL)repairMachineAfterHostCheck:(VIMMachine *)machine error:(NSError **)error {
    if(!VIMIsModernGuest(machine.guest)) {
        if(error)*error=VIMSessionError(VIMLocalized(@"vimsession.repair-supports-macos-mojave-and-later", @"Repair supports macOS Mojave and later."));return NO;
    }
    if(![self openMachineAfterHostCheck:machine error:error])return NO;
    VIMSession *session=sessions[SessionKey(machine)];
    if(session.preparing||session.preparationRequested||session.repairRequested) {
        if(error)*error=VIMSessionError(VIMLocalized(@"session.guest-setup-is-already-active", @"Guest setup is already active."));return NO;
    }
    session.repairRequested=YES;session.explicitRepair=YES;[session refreshGuestStatus];return YES;
}
- (BOOL)launch:(NSError **)error {
    BOOL windowsGuest=self.machine.windowsGuest;
    NSString *installer=self.machine.configuration[@"InstallerMedia"];
    NSURL *installerURL=nil;
    if(installer.length) {
        NSURL *sharedInstaller=self.machine.sharedInstallerURL;
        installerURL=sharedInstaller?:[self.machine.URL URLByAppendingPathComponent:installer];
        struct stat media;
        if(sharedInstaller&&lstat(installerURL.fileSystemRepresentation,&media)&&errno==ENOENT) {
            if(error)*error=VIMSessionError([NSString stringWithFormat:
                VIMLocalized(@"session.shared-installer-not-found-at-path", @"The installer for this virtual machine couldn’t be found at:\n\n%@"),installer]);
            return NO;
        }
        if(!windowsGuest&&![VIMInstallerAssembly validatePreparedMedia:installerURL guest:self.machine.guest error:error])return NO;
    }
    // Development root is an explicit debug preference, never an implicit
    // dependency on a developer's checkout in the shipping app.
    NSString *root=VIMDevelopmentSourceRoot();
#if defined(__arm64__)
    BOOL appleSilicon=YES;
#else
    BOOL appleSilicon=NO;
    int translated=0;size_t translatedSize=sizeof(translated);
    if(sysctlbyname("sysctl.proc_translated",&translated,&translatedSize,NULL,0)==0&&translated) {
        if(error)*error=VIMSessionError(VIMLocalized(@"session.open-the-apple-silicon-version-of-virtual-intel-mac-the", @"Open the Apple silicon version of ChimeraVM. The Intel app cannot use hardware virtualization through Rosetta."));
        return NO;
    }
#endif
    // Explicit development qualification of recovery/update environments that
    // do not contain the installed system's graphics support. This never edits
    // the VM receipt or discards its verified graphics transaction.
    BOOL installerDisplay=!windowsGuest&&(self.machine.requiresInstallerDisplayForBoot||
        [NSProcessInfo.processInfo.arguments containsObject:@"--installer-display"]);
    BOOL openGLSVGA=!windowsGuest&&self.machine.preMetalGuest&&
        [self.machine.configuration[@"LegacyDisplayAdapter"] isEqual:@"vmware"]&&
        !self.machine.requiresStandardVGAForUpdate;
    BOOL openGLDirectDisplay=openGLSVGA&&self.machine.passthroughOpenGLEnabled;
    NSString *qemu=[root stringByAppendingPathComponent:installerDisplay?
        @"artifacts/host-arm64/qemu-arm64-app-installer":@"artifacts/host-arm64/qemu-arm64-alternate-lookup-v2"];
    NSString *helper=[root stringByAppendingPathComponent:@"artifacts/host-arm64/apple-gfx-helper-app"];
    NSString *donor=[root stringByAppendingPathComponent:@"artifacts/host-arm64/donor-v2/Out/System/Library/Frameworks/ParavirtualizedGraphics.framework/Versions/A/ParavirtualizedGraphics"];
    NSString *bios=[root stringByAppendingPathComponent:@"vendor/qemu/pc-bios"];
    NSString *llvm=[root stringByAppendingPathComponent:@"artifacts/mojave/reference/payload/System/Library/PrivateFrameworks/GPUCompiler.framework/Versions/31001/Libraries/libLLVM.dylib"];
    if(!appleSilicon) {
        qemu=[root stringByAppendingPathComponent:@"artifacts/host-intel/qemu-system-x86_64-app"];
        helper=[root stringByAppendingPathComponent:@"artifacts/host-intel/apple-gfx-helper-app"];
    }
    if(windowsGuest&&appleSilicon&&root.length) {
        NSFileManager *fm=NSFileManager.defaultManager;
        NSArray *candidates=@[
            [root stringByAppendingPathComponent:@"Build/qemu-win-appkit/qemu-system-x86_64"],
            [root stringByAppendingPathComponent:@"Build/qemu-win-hvdbt/qemu-system-x86_64"],
            [root stringByAppendingPathComponent:@"Build/AppKitRuntime/bin/qemu-system-x86_64"]];
        for(NSString *candidate in candidates) {
            if([fm isExecutableFileAtPath:candidate]){qemu=candidate;break;}
        }
    }
    if(!root.length) {
        NSString *runtime=[NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:@"Runtime"];
        qemu=[runtime stringByAppendingPathComponent:@"bin/qemu-system-x86_64"];
        helper=[runtime stringByAppendingPathComponent:@"bin/apple-gfx-helper"];
        donor=[runtime stringByAppendingPathComponent:@"Donor/ParavirtualizedGraphics.framework/Versions/A/ParavirtualizedGraphics"];
        bios=[runtime stringByAppendingPathComponent:@"pc-bios"];
        llvm=[runtime stringByAppendingPathComponent:@"Donor/libLLVM.dylib"];
    }
    NSString *developmentQEMU=nil,*developmentError=nil;
    if(!VIMDevelopmentQEMUForMachine(NSProcessInfo.processInfo.arguments,self.machine.URL,
                                    &developmentQEMU,&developmentError)) {
        if(error)*error=VIMSessionError(developmentError);
        [self cleanUp];return NO;
    }
    if(developmentQEMU)qemu=developmentQEMU;
    // Mojave's optional GL command transport never replaces PVG's display
    // device. The development argument may override only its QEMU executable.
    NSArray *headlessArguments=NSProcessInfo.processInfo.arguments;
    NSUInteger headlessIndex=[headlessArguments indexOfObject:@"--development-headless-opengl-qemu"];
    BOOL headlessOpenGL=!windowsGuest&&[self.machine.guest isEqual:@"mojave"]&&!installerDisplay&&self.machine.passthroughOpenGLEnabled;
    if(headlessIndex!=NSNotFound) {
        NSString *candidate=headlessIndex+1<headlessArguments.count?headlessArguments[headlessIndex+1]:nil;
        if(![self.machine.guest isEqual:@"mojave"]||installerDisplay||!candidate.isAbsolutePath||
           ![NSFileManager.defaultManager isExecutableFileAtPath:candidate]) {
            if(error)*error=VIMSessionError(@"Headless OpenGL development requires an installed Mojave guest and an absolute QEMU executable path.");
            [self cleanUp];return NO;
        }
        qemu=candidate;
    }
    // macOS 27 removed the Intel guest protocol from system PVG. Earlier
    // systems load their system Intel slice normally (in the helper on ARM).
    BOOL extractedDonor=appleSilicon && NSProcessInfo.processInfo.operatingSystemVersion.majorVersion>=27;
    if(!extractedDonor)donor=@"/System/Library/Frameworks/ParavirtualizedGraphics.framework/Versions/A/ParavirtualizedGraphics";
    BOOL mojave=!windowsGuest&&[self.machine.guest isEqual:@"mojave"];
    // System frameworks can live only in the dyld cache; dlopen in the helper
    // is authoritative for that path, not fileExistsAtPath.
    NSArray *required=(windowsGuest||installerDisplay)?@[qemu,bios]:(appleSilicon?(extractedDonor?@[qemu,helper,donor,bios]:@[qemu,helper,bios]):@[qemu,bios]);
    for(NSString *path in required)if(![NSFileManager.defaultManager fileExistsAtPath:path]) {
        if(error)*error=VIMSessionError([VIMLocalized(@"session.missing-runtime-resource", @"Missing runtime resource: ") stringByAppendingString:path]);return NO;
    }
    if(appleSilicon && mojave && !installerDisplay && ![NSFileManager.defaultManager fileExistsAtPath:llvm]) {
        if(error)*error=VIMSessionError(VIMLocalized(@"session.the-mojave-shader-compiler-repair-resource-is-missing", @"The Mojave shader compiler repair resource is missing."));return NO;
    }
    // Keep the lock file in place: unlinking it would allow two processes to
    // lock different inodes for the same package. Do not follow a planted link.
    NSURL *lockURL=[self.machine.URL URLByAppendingPathComponent:@"State/Session.lock"];
    self.machineLock=open(lockURL.fileSystemRepresentation,O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC,0600);
    struct stat lockInfo;
    if(self.machineLock<0||fstat(self.machineLock,&lockInfo)||!S_ISREG(lockInfo.st_mode)||
       lockInfo.st_nlink!=1||flock(self.machineLock,LOCK_EX|LOCK_NB)) {
        if(self.machineLock>=0)close(self.machineLock);self.machineLock=-1;
        if(error)*error=VIMSessionError(VIMLocalized(@"session.this-mac-is-already-in-use-or-its-session-lock", @"This Mac is already in use, or its session lock could not be opened. Close its other session before starting it here."));
        return NO;
    }
    if(![self.machine verifyLaunchConfiguration:error]) {
        close(self.machineLock);self.machineLock=-1;
        return NO;
    }
    char directory[]="/tmp/vim-session.XXXXXX";
    if(!mkdtemp(directory)) {
        close(self.machineLock);self.machineLock=-1;
        if(error)*error=VIMSessionError(VIMLocalized(@"session.could-not-create-the-vm-session-directory", @"Could not create the VM session directory."));return NO;
    }
    self.runtimeDirectory=@(directory);
    self.expressState=windowsGuest?[VIMExpressInstallState loadForMachineURL:self.machine.URL configuration:self.machine.configuration]:nil;
    self.expressReadyTransitionStarted=NO;
    self.expressEarlyMediaPurgeInFlight=NO;
    self.expressPendingRebootScrim=NO;
    self.expressArchDetectedThisBoot=NO;
    self.expressArchProbeInFlight=NO;
    self.expressBlockStatsInFlight=NO;
    self.expressVisualHashValid=NO;
    self.expressHasBlockBaseline=NO;
    self.expressVisualFreezePaused=NO;
    self.expressAeroPhaseStartedUptime=0;
    [self ensureWindow];self.window.title=self.machine.name;self.window.contentView=[NSView new];
    NSView *content=self.window.contentView;
    content.wantsLayer=YES;
    content.layerContentsRedrawPolicy=NSViewLayerContentsRedrawNever;
    self.displayView=[[VIMMetalView alloc] initWithFrame:NSZeroRect];self.displayView.translatesAutoresizingMaskIntoConstraints=NO;
    NSString *keyboardLayout=VIMHostKeyboardLayout();
    self.displayView.appleISOKeyboard=[keyboardLayout isEqual:@"iso"];
    self.displayView.windowsKeyboardMapping=windowsGuest?VIMWindowsKeyboardMappingFromConfig(self.machine.editableConfiguration):VIMWindowsKeyboardMappingDefault;
    self.displayView.guestHasNaturalScrolling=!self.machine.windowsGuest&&![@[@"tiger",@"leopard",@"snowleopard"] containsObject:self.machine.guest];
    self.displayView.relativeMouseSupported=[self supportsRelativeMouse];
    self.displayView.relativeMouseRawInput=self.machine.relativeMouseRawInputEnabled;
    self.inputGeneration++;
    self.inputWaitingForPointer=nil;
    [self.inputCoalescer reset];self.inputCoalescer=nil;
    self.lastRunState=nil;self.pauseTransitionPending=NO;self.statusPending=NO;self.runStateQueryFailed=NO;
    self.pointerDeviceSynced=NO;
    if(VIMDragAndDropEnabled()) {
        __weak VIMSession *dropWeakSelf=self;
        self.displayView.fileDropHandler=^(NSArray<NSURL *> *urls,CGPoint normalizedPoint){
            [dropWeakSelf handleDroppedHostFiles:urls atNormalizedPoint:normalizedPoint];
        };
        [self.displayView registerForDraggedTypes:@[NSPasteboardTypeFileURL]];
    }
    // Apply this to the new view, not the view from the previous launch.
    // VGA draws its cursor into the frame and cannot receive PVG power messages.
    self.displayView.softwareCursor=installerDisplay&&!openGLDirectDisplay;
    self.displayView.scalingFilter=VIMScalingFilterFromString(self.effectiveDisplayScalingFilter);
    self.displayView.metalFXSharpness=(float)VIMDisplayMetalFXSharpness(self.machine.editableConfiguration)/100.0f;
    self.displayView.fsrSharpness=(float)VIMDisplayFSRSharpness(self.machine.editableConfiguration)/100.0f;
    self.displayView.adaptiveRefresh=self.displayAdaptiveRefresh;
    self.status=[NSTextField labelWithString:VIMLocalized(@"session.starting", @"Starting…")];self.status.textColor=NSColor.secondaryLabelColor;
    self.guestStatus=[NSTextField labelWithString:VIMLocalized(@"session.waiting-for-macos", @"Waiting for macOS…")];
    self.guestStatus.textColor=NSColor.secondaryLabelColor;
    self.guestStatus.lineBreakMode=NSLineBreakByTruncatingTail;
    self.shutdownButton=[NSButton buttonWithTitle:VIMLocalized(@"menu.shut-down", @"Shut Down") target:self action:@selector(shutdown:)];self.shutdownButton.enabled=NO;
    // Status labels remain diagnostic models, not permanent guest chrome.
    [content addSubview:self.displayView];
    [NSLayoutConstraint activateConstraints:@[
        [self.displayView.leadingAnchor constraintEqualToAnchor:content.leadingAnchor],
        [self.displayView.trailingAnchor constraintEqualToAnchor:content.trailingAnchor],
        [self.displayView.topAnchor constraintEqualToAnchor:content.topAnchor],
        [self.displayView.bottomAnchor constraintEqualToAnchor:content.bottomAnchor]]];
    self.displayView.inputLocked=self.expressInputLocked;
    if(self.expressState&&self.expressState.shouldShowOverlay) {
        [self attachExpressOverlayWithInitialScrim:YES];
    }
    self.previewSetupNotice=[NSUserDefaults.standardUserDefaults boolForKey:@"VIMDebugShowSetupNotice"];
    self.closedSetupNoticeHeading=nil;
    if(self.previewSetupNotice)[self showSetupNoticeAutomatic:YES automaticLogin:YES restarting:NO];
    [self installWindowControls:YES];
    // ensureWindow restored the last frame or chose a screen-fitted default.
    // Keep it even during installer/first-boot display handoff. Its fixed
    // 1280x800 framebuffer is scaled by the view, not a reason to overwrite
    // the user's saved window size/position on every unaccelerated launch.
    self.stateLabel=[NSTextField wrappingLabelWithString:@""];self.stateLabel.textColor=NSColor.whiteColor;self.stateLabel.alignment=NSTextAlignmentCenter;
    self.stateAction=[NSButton buttonWithTitle:VIMLocalized(@"library.start", @"Start") target:self action:@selector(startAgain:)];
    self.statePanel=[NSStackView stackViewWithViews:@[self.stateLabel,self.stateAction]];self.statePanel.orientation=NSUserInterfaceLayoutOrientationVertical;self.statePanel.spacing=16;self.statePanel.hidden=YES;
    self.statePanel.translatesAutoresizingMaskIntoConstraints=NO;[content addSubview:self.statePanel];
    [NSLayoutConstraint activateConstraints:@[[self.statePanel.centerXAnchor constraintEqualToAnchor:content.centerXAnchor],[self.statePanel.centerYAnchor constraintEqualToAnchor:content.centerYAnchor],[self.statePanel.widthAnchor constraintLessThanOrEqualToConstant:400]]];
    __weak VIMSession *weakSelf=self;
    self.displayConnection=[[VIMDisplayConnection alloc] initWithView:self.displayView failure:^(NSError *failure) {
        VIMSession *session=weakSelf;if(session.task.running)session.status.stringValue=failure.localizedDescription;
    } error:error];
    if(!self.displayConnection) { [self cleanUp];return NO; }
    NSString *windowsSurfaceService=nil;
    if(windowsGuest) {
        windowsSurfaceService=[self.displayConnection prepareSurfaceTransportWithError:error];
        if(!windowsSurfaceService) { [self cleanUp];return NO; }
        self.vmwareTools=[[VIMVMwareToolsController alloc] initWithSocketDirectory:self.runtimeDirectory error:error];
        if(!self.vmwareTools) { [self cleanUp];return NO; }
        [self observeWindowsDisplayReset];
        __weak VIMVMwareToolsController *displayTools=self.vmwareTools;
        self.displayView.guestPixelSizeChanged=^(uint32_t width,uint32_t height) {
            [displayTools noteGuestDisplayWidth:width height:height];
        };
        [self.vmwareTools loadConfiguration:self.machine.editableConfiguration];
        [self.vmwareTools setHostRefreshHz:[self.displayView currentHostRefreshHz]];
        self.vmwareTools.onGuestInfoChanged=^(NSDictionary<NSString *,NSString *> *info) {
            (void)info;
            VIMSession *session=weakSelf;if(!session)return;
            session.guestIPAddresses=session.vmwareTools.guestIPAddresses;
            [session publishDebugSessionSnapshot];
            [session.performanceMonitor noteSessionStateChanged];
        };
        self.vmwareTools.onStateChanged=^{
            VIMSession *session=weakSelf;if(!session)return;
            if(session.task.running&&!session.shutdownRequested)[session refreshGuestStatus];
            [session publishDebugSessionSnapshot];
            [session.performanceMonitor noteSessionStateChanged];
            if(session.vmwareTools.connected&&!session.pointerDeviceSynced) {
                session.pointerDeviceSynced=YES;
                [session selectPointerDevice];
            }
        };
        self.vmwareTools.onFileTransferProgress=^(VIMFileTransferProgress *progress) {
            VIMSession *session=weakSelf;if(!session)return;
            [session handleFileTransferProgress:progress];
        };
    }
    self.guestComputeActive=NO;
    [self.performanceMonitor noteSessionStateChanged];
    self.displayConnection.computeStateHandler=^(BOOL computeActive) {
        VIMSession *session=weakSelf;if(!session)return;
        session.guestComputeActive=computeActive;
    };
    __weak VIMDisplayConnection *weakDisplayConnection=self.displayConnection;
    self.displayView.vsyncTickHandler=^(uint64_t timestampNs, uint32_t hostHz) {
        [weakDisplayConnection sendVsyncTickNs:timestampNs hostHz:hostHz];
    };
    self.displayView.windowVisibilityChanged=^(BOOL visible, BOOL focused, uint32_t hostHz, BOOL inputPulse) {
        VIMSession *session=weakSelf;if(!session)return;
        [session.displayConnection requestWindowVisible:visible focused:focused hostHz:hostHz inputPulse:inputPulse];
        if(hostHz>=24&&hostHz<=240) {
            [session.vmwareTools setHostRefreshHz:hostHz];
        }
        if(session.expressState.isActive)[session handleExpressWindowVisibilityChanged:visible];
        [session updateVMActivity];
    };
    self.displayView.framePresentedObserver=^(NSUInteger completedFrames) {
        VIMSession *session=weakSelf;
        if(!session||completedFrames==0)return;
        if(session.expressPendingRebootScrim)return;
        BOOL clearedReboot=NO;
        if(session.expressState.inRebootTransition) {
            [session.expressState noteFirstPostRebootFrameDisplayed];
            [session.expressState saveWithError:nil];
            clearedReboot=YES;
        }
        if(session.expressOverlayView&&session.expressOverlayView.scrimVisible&&!session.displayView.displaySleeping) {
            session.expressOverlayView.scrimVisible=NO;
        }
        if(clearedReboot) {
            [session refreshExpressOverlayUI];
        }
    };
    self.displayView.mouseFocusChanged=^(BOOL entered) {
        VIMSession *session=weakSelf;if(!session||!session.task.running)return;
        if(entered) {
            [session.vmwareTools setWindowFocused:YES];
            [session.vmwareTools syncHostClipboardIfNeeded];
        } else {
            [session.vmwareTools requestGuestClipboard];
            [session.vmwareTools setWindowFocused:NO];
        }
    };
    self.displayView.clipboardPasteRequested=^{
        VIMSession *session=weakSelf;if(!session||!session.task.running)return;
        [session.vmwareTools syncHostClipboardIfNeeded];
    };
    self.displayView.dragEnteredHandler=^NSDragOperation(NSArray<NSURL *> *fileURLs, CGPoint guestPoint) {
        VIMSession *session=weakSelf;
        if(!session||!session.task.running||!session.vmwareTools)return NSDragOperationNone;
        return [session.vmwareTools beginHostDragWithFileURLs:fileURLs atGuestPoint:guestPoint]
            ? NSDragOperationCopy
            : NSDragOperationNone;
    };
    self.displayView.dragUpdatedHandler=^NSDragOperation(NSArray<NSURL *> *fileURLs, CGPoint guestPoint) {
        VIMSession *session=weakSelf;
        if(!session||!session.task.running||!session.vmwareTools||
           ![session.vmwareTools canAcceptHostDragWithFileURLs:fileURLs])
            return NSDragOperationNone;
        [session.vmwareTools updateHostDragAtGuestPoint:guestPoint];
        return NSDragOperationCopy;
    };
    self.displayView.dragExitedHandler=^{
        VIMSession *session=weakSelf;
        if(!session||!session.vmwareTools)return;
        [session.vmwareTools cancelHostDrag];
    };
    self.displayView.dragDropHandler=^BOOL(NSArray<NSURL *> *fileURLs, CGPoint guestPoint) {
        VIMSession *session=weakSelf;
        if(!session||!session.task.running||!session.vmwareTools)return NO;
        return [session.vmwareTools performHostDropWithFileURLs:fileURLs atGuestPoint:guestPoint];
    };
    // External renderer: authenticate its exact PID before launch.
    // In-process OpenGL instead authenticates the spawned QEMU below,
    // while the guest remains paused. No arbitrary first-peer authentication.
    NSString *rendererPID=NSProcessInfo.processInfo.environment[@"VIM_OPENGL_RENDERER_PID"];
    NSString *inprocessLibrary=NSProcessInfo.processInfo.environment[@"VIM_PASSTHROUGH_OPENGL_INPROCESS_LIBRARY"];
    if(headlessOpenGL&&!inprocessLibrary.length)
        inprocessLibrary=[NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:@"Runtime/bin/libVIMPassthroughOpenGLHost.dylib"];
    if(openGLDirectDisplay && !inprocessLibrary && !rendererPID.length) {
        NSString *bundled=[NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:@"Runtime/bin/libVIMPassthroughOpenGLHost.dylib"];
        if([NSFileManager.defaultManager isReadableFileAtPath:bundled])inprocessLibrary=bundled;
    }
    BOOL openGLInprocess=openGLDirectDisplay && inprocessLibrary!=nil;
    if(openGLInprocess && (!inprocessLibrary.isAbsolutePath ||
        ![NSFileManager.defaultManager isReadableFileAtPath:inprocessLibrary])) {
        if(error)*error=VIMSessionError(VIMLocalized(@"session.the-opengl-graphics-library-is-missing-or-unreadable", @"The OpenGL graphics library is missing or unreadable."));
        [self cleanUp];return NO;
    }
    if(openGLDirectDisplay && !openGLInprocess && rendererPID.length) {
        int pid=0;NSScanner *scanner=[NSScanner scannerWithString:rendererPID];
        NSError *surfaceError=nil;
        if(![scanner scanInt:&pid] || !scanner.isAtEnd || pid<=0 ||
           !VIMPrepareOpenGLSurfaceEndpoint(self.displayConnection,pid,self.runtimeDirectory,&surfaceError)) {
            if(error)*error=surfaceError?:VIMSessionError(VIMLocalized(@"session.the-opengl-renderer-could-not-be-connected", @"The OpenGL renderer could not be connected."));
            [self cleanUp];return NO;
        }
    }
    if(windowsGuest) {
        self.retinaEnabled=self.windowsRetinaEnabled;
        self.displayMode=self.retinaEnabled?@"space":@"scaled";
        self.persistedAutoFitLogicalSize=[self storedAutoFitLogicalSize];
        self.preservingPersistedAutoFitTarget=NO;
    } else {
        self.displayMode=(installerDisplay&&!openGLDirectDisplay)?@"scaled":VIMDisplayMode(self.machine.configuration);self.retinaEnabled=![self.displayMode isEqual:@"scaled"];
    }
    [content layoutSubtreeIfNeeded];
    CGFloat initialScale=windowsGuest?
        self.windowsEffectiveBackingScale:
        ([self.displayMode isEqual:@"retina"]?2:(self.retinaEnabled?self.window.backingScaleFactor:1));
    NSSize initialPixels=windowsGuest?
        [self windowsRequestedPixelSizeForFactor:initialScale]:
        VIMRequestedGuestPixelSizeWithin(self.displayView.bounds.size,initialScale,
            self.machine.preMetalGuest,[self.displayMode isEqual:@"retina"],NO,self.machine.guestDisplayMaxWidth);
    if(windowsGuest&&self.vmwareTools) {
        self.vmwareTools.autoDisplayScalingEnabled=self.windowsAutoDisplayScalingEnabled;
        self.vmwareTools.guestSupportsLiveDisplayScaling=VIMWindowsGuestSupportsLiveHiDPI(self.machine.guest);
        if(self.windowsAutoDisplayScalingEnabled&&VIMWindowsGuestSupportsLiveHiDPI(self.machine.guest)) {
            uint32_t initialPct=self.windowsRetinaEnabled?VIMQuantizedDisplayScalePercent(initialScale):100u;
            self.lastRequestedScalePercent=initialPct;
            [self.vmwareTools requestGuestDisplayScalingPercent:initialPct forScreenSize:initialPixels liveReset:YES];
        }
    }
    // A fresh Big Sur WindowServer can compose correctly while the first
    // high-resolution PVG scanout remains black on Apple silicon. Starting
    // with a distinct boot mode makes the verified console selection a real
    // mode change, so the display channel receives a new scanout. Keep the
    // user's requested mode and graphics backend throughout.
    self.hostAssemblyDisplayBootstrap=appleSilicon&&!installerDisplay&&[self.machine.guest isEqual:@"bigsur"]&&
        self.machine.hasHostStagedAssistantGraphics;
    if(self.hostAssemblyDisplayBootstrap)
        initialPixels=NSEqualSizes(initialPixels,NSMakeSize(1280,800))?NSMakeSize(1024,768):NSMakeSize(1280,800);
    // Queue before connection: both in-process PVG and the Rosetta helper
    // receive the window size as soon as their private display channel opens.
    if(!installerDisplay)[self.displayConnection requestWidth:initialPixels.width height:initialPixels.height
        density:self.machine.preMetalGuest?([self.displayMode isEqual:@"retina"]?2:1):0];
    NSString *qmp=[self.runtimeDirectory stringByAppendingPathComponent:@"control"];
    self.windowsRuntimeArchitecture=nil;
    self.control=[[VIMQMPConnection alloc] initWithSocketPath:qmp];
    __weak VIMSession *eventSession=self;
    self.control.lifecycleEventHandler=^(NSDictionary *event){
        VIMSession *session=eventSession;if(!session)return;
        NSString *kind=event[@"event"];
        if([kind isEqual:@"DEVICE_DELETED"])[session.usbClient deviceWasDeleted:event[@"data"][@"device"] control:session.control];
        if([kind isEqual:@"DEVICE_DELETED"]) {
            if([event[@"data"][@"device"] isEqual:@"image-usb"])[session.imageDevices removeObject:@0];
            for(NSUInteger slot=1;slot<VIMImageSlotCount;slot++)
                if([event[@"data"][@"device"] isEqual:[NSString stringWithFormat:@"image-usb-%lu",(unsigned long)slot]])[session.imageDevices removeObject:@(slot)];
        }
        if([kind isEqual:@"RESET"]) {
            session.guestIPAddresses=nil;
            session.displayToolDirectory=nil;
            session.displayView.displaySleeping=YES;session.displayView.displaySleeping=NO;
        } else if([kind isEqual:@"SUSPEND"]||[kind isEqual:@"SHUTDOWN"]) {
            if([kind isEqual:@"SHUTDOWN"]&&[@[@"guest-reset",@"host-qmp-system-reset"] containsObject:event[@"data"][@"reason"]?:@""]&&
               !session.shutdownRequested&&!session.closeAfterShutdown&&
               ![NSProcessInfo.processInfo.arguments containsObject:@"--trace-boot-exceptions"]) {
                session.relaunchForGuestReboot=YES;
                if(session.expressState.isActive) {
                    session.expressPendingRebootScrim=YES;
                    if(session.expressOverlayView) {
                        session.expressOverlayView.scrimText=VIMLocalized(@"express.overlay.scrim.restarting", @"Restarting Windows…");
                        session.expressOverlayView.scrimVisible=YES;
                    }
                }
            }
            session.displayView.displaySleeping=YES;session.statePanel.hidden=YES;
            if([kind isEqual:@"SUSPEND"]){session.lastRunState=@"suspended";session.status.stringValue=VIMLocalized(@"session.sleeping", @"Sleeping");[session updateInstallationActivity];[session.performanceMonitor noteSessionStateChanged];[session updatePauseToolbarItem];[NSNotificationCenter.defaultCenter postNotificationName:@"VIMLibraryChanged" object:nil];}
        } else if([kind isEqual:@"WAKEUP"]||[kind isEqual:@"RESUME"]) {
            [session applyRunState:@"running"];
            if(session.machine.windowsGuest)[session scheduleWindowsGuestClockSync];
            if(session.window.isKeyWindow)[session.displayView syncCapsLockIfNeededWithFlags:NSEvent.modifierFlags];
        } else if([kind isEqual:@"STOP"]) {
            [session applyRunState:@"paused"];
        } else if([kind isEqual:@"DEVICE_TRAY_MOVED"]&&[event[@"data"][@"tray-open"] isEqual:@YES]&&!session.mediaChangePending) {
            NSString *identifier=event[@"data"][@"id"]?:event[@"data"][@"device"];
            NSMutableDictionary *removed=[NSMutableDictionary new];
            if([identifier isEqual:VIMImageSlotDevice(0,session.insertedMediaFormat)]) {
                BOOL wasAutoMounted=session.autoMountedOpticalPath.length&&[session.insertedMediaPath isEqual:session.autoMountedOpticalPath];
                if(session.insertedMediaPath.length&&!wasAutoMounted)removed[@0]=session.insertedMediaPath;
                session.insertedMediaPath=@"";session.insertedMediaFormat=nil;
                session.insertedMediaDev=0;session.insertedMediaInode=0;
                if(wasAutoMounted) {
                    session.autoMountedOpticalPath=nil;
                    [NSNotificationCenter.defaultCenter postNotificationName:@"VIMLibraryChanged" object:nil];
                }
            }
            for(NSUInteger slot=1;slot<VIMImageSlotCount;slot++)
                if([identifier isEqual:VIMImageSlotDevice(slot,@"raw")]||[identifier isEqual:VIMImageSlotDevice(slot,@"dmg")]) {
                    NSString *path=session.additionalMedia[@(slot)][@"Path"];
                    if(path.length)removed[@(slot)]=path;
                    [session.additionalMedia removeObjectForKey:@(slot)];
                }
            if(removed.count) {
                NSError *failure=nil;
                if(![session.machine saveCollectionEdit:VIMForgetImages(removed) error:&failure])VIMPresentError(failure,session.window);
            }
        }
        NSData *json=[NSJSONSerialization dataWithJSONObject:event options:0 error:NULL];
        NSString *line=[[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding];
        [session.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] Lifecycle: %@\n",line] dataUsingEncoding:NSUTF8StringEncoding]];
    };
    self.guestAgent=[[VIMGuestAgent alloc] initWithSocketPath:[self.runtimeDirectory stringByAppendingPathComponent:@"guest-agent"]];
    if([@[@"mojave",@"catalina"] containsObject:self.machine.guest])
        self.guestAgent.recoverySocketPath=[self.runtimeDirectory stringByAppendingPathComponent:@"recovery-agent"];
    self.openGLDesktopMonitoring=NO;self.openGLSetupMediaAttached=NO;
    self.openGLLargeResizeReady=NO;
    self.mavericksSMBCheckedBoot=nil;
    self.mojaveOpenGLSelectionChecked=NO;
    self.guestAgent.preMetalGuest=self.machine.preMetalGuest;
    self.guestAgent.tigerGuest=[self.machine.guest isEqual:@"tiger"];
    if(self.machine.preMetalGuest)self.guestAgent.processPollInterval=1;
    if(self.machine.preMetalGuest){
        self.openGLSetup=[[VIMOpenGLSetup alloc] initWithMachine:self.machine agent:self.guestAgent control:self.control];
        self.openGLSetup.showProgress=^(BOOL automatic,BOOL automaticLogin){
            VIMSession *session=weakSelf;
            if(session.task.running&&!session.shutdownRequested)
                [session showSetupNoticeAutomatic:automatic automaticLogin:automaticLogin restarting:NO];
        };
        self.openGLSetup.logVerificationFailure=^(NSString *message){
            [weakSelf.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] %@\n",message]
                dataUsingEncoding:NSUTF8StringEncoding]];
        };
    }
    else {
        self.modernSetup=[[VIMModernSetup alloc] initWithMachine:self.machine agent:self.guestAgent];
        // Progress is only reported while Recovery runs the installer, which
        // can take most of the install time before any step completes.
        self.modernSetup.progress=^(NSString *message){weakSelf.guestStatus.stringValue=message;[weakSelf showRecoveryInstallNotice];};
        self.modernSetup.showAccountProgress=^(BOOL automaticLogin){
            VIMSession *session=weakSelf;
            if(!session.task.running||session.shutdownRequested)return;
            [session showSetupNoticeAutomatic:YES automaticLogin:automaticLogin restarting:NO];
        };
    }
    self.developmentSetupDeferred=[NSProcessInfo.processInfo.arguments containsObject:@"--development-defer-guest-setup"];
    NSString *statusTool=self.guestAgent.tigerGuest?[NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:@"Runtime/OpenGLGuests/tiger/opengl-desktop-status"]:
        self.machine.preMetalGuest?[NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:[NSString stringWithFormat:@"Runtime/OpenGLGuests/%@/opengl-desktop-status",self.machine.guest]]:root.length?[root stringByAppendingPathComponent:@"prebuilt/tools/guest-status"]:
        [NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:@"Runtime/GuestTools/guest-status"];
    self.guestStatusTool=[NSData dataWithContentsOfFile:statusTool];
    NSDictionary *config=self.machine.configuration;
    self.shutdownRequested=NO;self.closeAfterShutdown=NO;
    BOOL classicInstaller=self.machine.preMetalGuest&&[config[@"InstallerMedia"] length]>0&&[config[@"InstallState"] isEqual:@"installing"];
    if(!windowsGuest) {
        self.displayMode=(installerDisplay&&!openGLDirectDisplay)||classicInstaller?@"scaled":VIMDisplayMode(config);
        if(openGLDirectDisplay&&self.supportsRetinaDisplay&&!config[@"DisplayMode"]&&!config[@"RetinaEnabled"]&&self.window.backingScaleFactor<=1)
            self.displayMode=@"scaled";
        self.retinaEnabled=![self.displayMode isEqual:@"scaled"];
    }
    self.observedDisplayMode=nil;
    self.networkLinkConnected=!config[@"NetworkConnected"]||[config[@"NetworkConnected"] boolValue];
    NSString *firmwareRoot=root.length?[root stringByAppendingPathComponent:@"Build/DevelopmentFirmware"]:
        [NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:@"Runtime/Firmware"];
    NSString *commonFirmware=[firmwareRoot stringByAppendingPathComponent:@"Common"];
    BOOL packageResearchFirmware=self.machine.openGLResearchGuest&&![config[@"FirmwareSource"] isEqual:@"application"];
    firmwareRoot=[firmwareRoot stringByAppendingPathComponent:packageResearchFirmware?@"mojave":self.machine.guest];
    // One immutable EFI per OS. OpenCore reads these eight bytes once through
    // QEMU fw_cfg, after OpenCore's baseline and before macOS starts.
    // No generated EFI, copied template or separate policy variable in NVRAM.
    NSString *firmwareCode=[firmwareRoot stringByAppendingPathComponent:@"CODE.fd"];
    if(![NSFileManager.defaultManager fileExistsAtPath:firmwareCode])
        firmwareCode=[commonFirmware stringByAppendingPathComponent:@"CODE.fd"];
    NSString *firmwareEFI=[commonFirmware stringByAppendingPathComponent:@"EFI.img"];
    if(![NSFileManager.defaultManager fileExistsAtPath:firmwareEFI])
        firmwareEFI=[firmwareRoot stringByAppendingPathComponent:@"EFI.img"];
    // A host-built assistant root needs the OpenGL registration at its very
    // first boot, before VerifyLivePVG can attest the staged drivers.
    BOOL preparedGL=VIMIsAssistantGuest(self.machine.guest)&&
        (self.machine.hasPublishedGuestGraphics||self.machine.hasHostStagedAssistantGraphics)&&
        ![NSUserDefaults.standardUserDefaults boolForKey:@"VIMDevelopmentDisableGuestOpenGL"];
    BOOL signatureOnly=[VIMGuestBootPolicy readyAtURL:[self.machine.URL URLByAppendingPathComponent:@"State/BootPolicy.plist"]
        guest:self.machine.guest identifier:config[@"Identifier"]];
    NSString *bootPolicy=[NSString stringWithFormat:@"name=opt/org.virtualintelmac/boot-policy,string=VIM1%c%c00",
        signatureOnly?'S':'L',preparedGL?'1':'0'];
    // Old research guests retain their own known-compatible OpenCore and CODE
    // files. Never apply the supported guests' EFI boot policy or root patches.
    NSString *efiOverride=packageResearchFirmware?
        [self.machine.URL.path stringByAppendingPathComponent:config[@"BootMedia"]]:nil;
    NSArray *launchArguments=NSProcessInfo.processInfo.arguments;
    NSUInteger overrideIndex=[launchArguments indexOfObject:@"--guest-efi"];
    if(overrideIndex!=NSNotFound) {
        efiOverride=overrideIndex+1<launchArguments.count?launchArguments[overrideIndex+1]:nil;
        int fd=efiOverride.isAbsolutePath?open(efiOverride.fileSystemRepresentation,O_RDONLY|O_NOFOLLOW|O_CLOEXEC):-1;
        char signature[8]={0};struct stat information;
        BOOL valid=fd>=0&&!fstat(fd,&information)&&S_ISREG(information.st_mode)&&pread(fd,signature,8,512)==8&&!memcmp(signature,"EFI PART",8);
        if(fd>=0)close(fd);
        if(!valid){if(error)*error=VIMSessionError(@"--guest-efi requires an absolute path to a regular GPT EFI disk image. The VM’s firmware was not changed.");[self cleanUp];return NO;}
    }
    if(!windowsGuest) {
        for(NSString *file in @[firmwareCode,efiOverride?:firmwareEFI])if(![NSFileManager.defaultManager fileExistsAtPath:file]) {
            if(error)*error=VIMSessionError(VIMLocalized(@"session.this-app-is-missing-its-firmware-rebuild-or-reinstall-the", @"This app is missing its firmware. Rebuild or reinstall the complete app."));
            [self cleanUp];return NO;
        }
    }
    NSString *(^path)(NSString *)=^NSString *(NSString *key){
        if([key isEqual:@"Firmware"])return VIMOptionPath(packageResearchFirmware?
            [self.machine.URL.path stringByAppendingPathComponent:config[@"Firmware"]]:
            firmwareCode);
        if([key isEqual:@"BootMedia"])return VIMOptionPath(efiOverride?:firmwareEFI);
        if([key isEqual:@"Disk"]&&[config[@"DiskExternal"] isEqual:@YES])return VIMOptionPath(config[key]);
        if([key isEqual:@"InstallerMedia"])return VIMOptionPath(installerURL.path);
        return VIMOptionPath([self.machine.URL.path stringByAppendingPathComponent:config[key]]);
    };
    NSString *memory=[config[@"MemoryMiB"] stringValue];
    // The documented shared network is IPv4. Do not advertise a second IPv6
    // default route that can black-hole connections on IPv4-only host networks.
    NSMutableString *network=[NSMutableString stringWithString:@"user,id=net0,ipv6=off"];
    NSString *mac=VIMNetworkMACAddress(config);
    // Windows guests have no macOS Remote Login / guest-SMB forwarding UI;
    // skip unused hostfwd listeners so qemu-system-x86_64 does not open TCP LISTEN sockets.
    if(!windowsGuest&&[config[@"SSHEnabled"] boolValue])[network appendFormat:@",hostfwd=tcp:127.0.0.1:%ld-:22",[config[@"SSHPort"] integerValue]];
    if(!windowsGuest&&[config[@"FileSharingEnabled"] boolValue])[network appendFormat:@",hostfwd=tcp:127.0.0.1:%ld-:445",[config[@"FileSharingPort"] integerValue]];
    if(![VIMNetworkMode(config) isEqual:@"shared"])network=[NSMutableString stringWithString:@"socket,id=net0,fd=0"];
    NSString *cpu=VIMEmulatedCPUModel(self.machine.guest,appleSilicon);
    // Use one virtual timestamp rate on ARM. At the default 1 GHz, early
    // XNU releases can wrap their nanotime multiplier or have no matching
    // commpage routine. This is not an instruction-speed limit. Intel HVF
    // keeps its hardware counter.
    // Mavericks rejects newer Intel models in cpuid_set_info before drivers
    // start (verified "Unsupported CPU" on the Ice Lake HVF host). Keep the
    // same supported Penryn identity as its TCG path; HVF still executes guest
    // instructions natively. Do not change supported production guests.
    if(!appleSilicon&&!self.machine.preMetalGuest)cpu=mojave?@"host,model=94":@"host";
    // Explicit, nonpersistent research comparison. Mavericks knows Haswell;
    // on ARM this also qualifies VEX hand-offs without changing shipping CPUs.
    NSUInteger openGLCPUOption=[launchArguments indexOfObject:@"--opengl-cpu-model"];
    if(openGLCPUOption!=NSNotFound) {
        NSString *model=openGLCPUOption+1<launchArguments.count?launchArguments[openGLCPUOption+1]:@"";
        if(!self.machine.openGLResearchGuest||![@[@"penryn",@"haswell"] containsObject:model]) {
            if(error)*error=VIMSessionError(@"--opengl-cpu-model requires a research Mac and penryn or haswell. The Mac was not started.");
            [self cleanUp];return NO;
        }
        if([model isEqual:@"haswell"])cpu=@"Haswell,vendor=GenuineIntel,+pcid,-hle,-rtm";
        if(appleSilicon&&[model isEqual:@"haswell"])
            cpu=[cpu stringByAppendingString:@",stepping=4,-tsc-deadline,-invpcid,tsc-frequency=1200000000,vmware-cpuid-freq=off"];
        [self.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] Research CPU comparison: %@\n",model] dataUsingEncoding:NSUTF8StringEncoding]];
    }
    NSString *sataDisk=@"ide-hd,bus=ide.1,drive=macos,bootindex=2,rotation_rate=1";
    NSString *nvmeDisk=@"nvme,drive=macos,serial=VIM00000001,bus=pcie.0,addr=0x8,bootindex=2";
    // Big Sur on ARM TCG can hand off to XNU over SATA and then wait
    // indefinitely for its root volume. The same installed disk boots over
    // native NVMe. Keep the controller stable across later update boots;
    // leave Intel, earlier systems and ongoing installations on SATA.
    BOOL installedBigSur=appleSilicon&&VIMIsAssistantGuest(self.machine.guest)&&
        [@[@"installed",@"imported-prepared"] containsObject:config[@"InstallState"]?:@""];
    NSString *systemDiskDevice=installedBigSur?nvmeDisk:sataDisk;
    NSUInteger diskOption=[launchArguments indexOfObject:@"--system-disk-interface"];
    if(diskOption!=NSNotFound) {
        NSString *interface=diskOption+1<launchArguments.count?launchArguments[diskOption+1]:@"";
        if(![@[@"sata",@"nvme"] containsObject:interface]) {
            if(error)*error=VIMSessionError(@"--system-disk-interface requires sata or nvme. The Mac was not started.");
            [self cleanUp];return NO;
        }
        systemDiskDevice=[interface isEqual:@"nvme"]?nvmeDisk:sataDisk;
        [self.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] Development system disk interface: %@\n",interface] dataUsingEncoding:NSUTF8StringEncoding]];
    }
    self.task=[NSTask new];self.task.executableURL=[NSURL fileURLWithPath:qemu];
    // Interactive VM execution is user-initiated work, not a maintenance job.
    // Match UTM's launcher policy; guest realtime audio runs inside ordinary
    // vCPU threads and cannot promote those host threads itself.
    self.task.qualityOfService=NSQualityOfServiceUserInitiated;
    if(self.networkClient.socket)self.task.standardInput=self.networkClient.socket;
    // Input uses USB throughout, including firmware. Do not also publish an
    // unused PS/2 keyboard: the legacy Voodoo driver identifies it as generic
    // and independently triggers Keyboard Setup Assistant despite Apple USB ID.
    // Explicit development isolation: keep the production devices, memory and
    // display path while enabling TCG's guest watchpoints on an Intel builder.
    BOOL developmentTCG=[NSProcessInfo.processInfo.arguments containsObject:@"--development-tcg"];
    NSMutableDictionary *cpuConfiguration=[config mutableCopy];
    NSUInteger backendOption=[launchArguments indexOfObject:@"--cpu-backend"];
    if(backendOption!=NSNotFound) {
        NSString *value=backendOption+1<launchArguments.count?launchArguments[backendOption+1]:@"";
        if(![@[@"hybrid",@"tcg"] containsObject:value]) {
            if(error)*error=VIMSessionError(@"--cpu-backend requires hybrid or tcg.");
            [self cleanUp];return NO;
        }
        cpuConfiguration[@"CPUBackend"]=value;
    }
    NSUInteger x87ModeOption=[launchArguments indexOfObject:@"--x87-mode"];
    if(x87ModeOption!=NSNotFound) {
        NSString *value=x87ModeOption+1<launchArguments.count?launchArguments[x87ModeOption+1]:@"";
        if(![@[@"accurate",@"balanced",@"fast"] containsObject:value]) {
            if(error)*error=VIMSessionError(@"--x87-mode requires accurate, balanced, or fast.");
            [self cleanUp];return NO;
        }
        cpuConfiguration[@"X87Mode"]=value;
    }
    self.effectiveX87Mode=VIMX87Mode(cpuConfiguration);
    BOOL emulation=developmentTCG||VIMCPUUsesEmulation(cpuConfiguration,appleSilicon);
    self.launchedCPUBackend=appleSilicon?(emulation?@"TCG":@"Hybrid"):@"HVF";
    NSUInteger configuredCPU=MAX((NSUInteger)1,[config[@"CPUCount"] unsignedIntegerValue]);
    NSUInteger minimumMemory=VIMIsXPWindowsGuest(self.machine.guest)?512:1024;
    NSUInteger configuredMemory=MAX(minimumMemory,[config[@"MemoryMiB"] unsignedIntegerValue]);
    NSUInteger effectiveCPU=(appleSilicon&&!emulation)?MIN(configuredCPU,VIMHybridMaximumVCPUs):configuredCPU;
    NSUInteger effectiveMemory=(appleSilicon&&!emulation)?MIN(configuredMemory,VIMHybridMaximumMemoryMiB):configuredMemory;
    if(effectiveCPU!=configuredCPU||effectiveMemory!=configuredMemory)
        [self.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] Hybrid Hypervisor capped CPU/memory for this boot: %lu cores, %lu MB (configured %lu cores, %lu MB)\n",
            (unsigned long)effectiveCPU,(unsigned long)effectiveMemory,(unsigned long)configuredCPU,(unsigned long)configuredMemory] dataUsingEncoding:NSUTF8StringEncoding]];
    memory=[NSString stringWithFormat:@"%lu",(unsigned long)effectiveMemory];
    BOOL earlyAppleXHCI=[@[@"lion",@"mountainlion",@"mavericks",@"yosemite"] containsObject:self.machine.guest];
    NSString *xhciDevice=@"qemu-xhci,id=xhci,bus=pcie.0,addr=0x7";
    // El Capitan binds the 64-bit BAR, but its MSI-X path delays physical
    // storage completions. Classic MSI also serves the earlier driver.
    if(earlyAppleXHCI||[self.machine.guest isEqual:@"elcapitan"])
        xhciDevice=[xhciDevice stringByAppendingString:@",msi=on,msix=off,conditional-intr-mapping=on"];
    // Only the early AppleUSBXHCI stack needs a low BAR and bulk-ring help.
    if(earlyAppleXHCI)xhciDevice=[xhciDevice stringByAppendingString:@",x-bar-32bit=on,x-bulk-event-data=on"];
    NSString *audioInput=VIMAudioSelection(config,YES);
    if(![audioInput isEqual:@"disabled"]&&
       [AVCaptureDevice authorizationStatusForMediaType:AVMediaTypeAudio]!=AVAuthorizationStatusAuthorized)
        audioInput=@"disabled";
    NSMutableDictionary<NSNumber *,NSString *> *unavailableImages=[NSMutableDictionary new];
    NSMutableArray *baseArguments=nil;
    NSString *debugQMP=[self.runtimeDirectory stringByAppendingPathComponent:@"debug-qmp.sock"];
    self.debugQMPPath=debugQMP;
    self.debugQGAPath=nil;
    self.debugSessionID=self.machine.configuration[@"Identifier"]?:SessionKey(self.machine);
    NSString *win11UnattendLog=nil;
    NSString *xpUnattendLog=nil;
    NSString *prioPagesLog=nil;
    NSString *gpuLaunchLog=nil;
    NSString *neptuneLaunchLog=nil;
    NSString *dseLaunchLog=nil;
    NSString *tpmLaunchLog=nil;
    NSString *resolvedVirtIOBase=nil;
    NSString *resolvedVirtIOLibPath=nil;
    NSString *resolvedVirtIORenderServer=nil;
    NSString *resolvedVenusVulkanLib=nil;
    BOOL virtioVenusActive=NO;
    BOOL hasStartPausedFlag=NO;
    self.expressSetupISOAttached=NO;
    self.expressFloppyAttached=NO;
    self.expressInstallCleanupInFlight=NO;
    self.expressInstallCleanupDone=NO;
    [self.expressInstallCleanupTimer invalidate];self.expressInstallCleanupTimer=nil;
    [self.expressTickTimer invalidate];self.expressTickTimer=nil;
    [self stopExpressOVMFCDKeyInjection];
    [self.expressLogonCompleteGraceTimer invalidate];self.expressLogonCompleteGraceTimer=nil;
    self.expressEarlyMediaPurgeInFlight=NO;
    self.expressPendingRebootScrim=NO;
    self.expressArchProbeInFlight=NO;
    self.expressBlockStatsInFlight=NO;
    self.launchedWindowsFirmware=nil;
    if(windowsGuest) {
        BOOL isWinXP=VIMIsXPWindowsGuest(self.machine.guest);
        BOOL hasProfile=config[@"GuestBuild"]||config[@"GuestVersion"]||config[@"MachineChipset"];
        NSString *winFirmware=VIMWindowsFirmwareSource(self.machine.guest,config);
        self.launchedWindowsFirmware=winFirmware;
        NSString *firmwareMode=VIMWindowsFirmwareMode(config,self.machine.guest);
        BOOL uefiWindows=![firmwareMode isEqual:@"bios"];
        NSString *diskFormat=[config[@"DiskFormat"] isEqual:@"raw"]?@"raw":@"qcow2";
        if(!config[@"DiskFormat"]&&[[config[@"Disk"] pathExtension].lowercaseString isEqual:@"raw"])diskFormat=@"raw";
        NSString *diskBus=config[@"DiskBus"];
        BOOL useIDE=[diskBus isEqual:@"ide"]||(isWinXP&&!diskBus.length);
        BOOL useNVMe=!useIDE&&uefiWindows&&[diskBus isEqual:@"nvme"];
        BOOL useVirtioBlk=!useIDE&&!useNVMe&&([diskBus isEqual:@"virtio"]||[diskBus isEqual:@"virtio-blk"]);
        NSString *winChipset=hasProfile?VIMWindowsChipset(self.machine.guest,config):(uefiWindows?@"q35":@"pc");
        NSString *winStorageBus=VIMWindowsStorageBus(self.machine.guest,config);
        if(hasProfile) {
            cpu=VIMWindowsCPUArgument(self.machine.guest,config,appleSilicon,emulation);
            NSUInteger maximum=(appleSilicon&&!emulation)?VIMHybridMaximumMemoryMiB:1048576;
            memory=[@(VIMWindowsEffectiveMemoryMiB(self.machine.guest,config,effectiveMemory,maximum)) stringValue];
        }
        NSMutableDictionary<NSString *,NSString *> *effectiveEnv=[NSProcessInfo.processInfo.environment mutableCopy];
        if(self.debugLaunchEnvironment.count)[effectiveEnv addEntriesFromDictionary:self.debugLaunchEnvironment];
        NSUInteger dseFlag=[launchArguments indexOfObject:@"--dse-compat"];
        if(dseFlag!=NSNotFound) {
            NSString *val=dseFlag+1<launchArguments.count?[(NSString *)launchArguments[dseFlag+1] lowercaseString]:@"";
            if(![@[@"0",@"1",@"2",@"off",@"false",@"whitelist",@"permissive"] containsObject:val]) {
                if(error)*error=VIMSessionError(@"--dse-compat requires off/0, whitelist/1, or permissive/2.");
                [self cleanUp];return NO;
            }
            effectiveEnv[@"LC_HVDBT_DSE_COMPAT"]=val;
        }
        NSString *gpuPref=VIMResolveWindowsGPU(config,effectiveEnv,error);
        if(!gpuPref){[self cleanUp];return NO;}
        NSString *virtioDXBackend=self.forceDXMTFallback?@"dxmt":VIMResolveRequestedNeptuneBackend(config,effectiveEnv,NULL,error);
        if(!virtioDXBackend){[self cleanUp];return NO;}
        NSString *dseCompatMode=VIMEffectiveDriverSignatureCompat(config,effectiveEnv);
        BOOL useVirtioGPU=[gpuPref isEqual:@"virtio-gpu"];
        BOOL stdVGA=[gpuPref isEqual:@"vga"];
        BOOL virtioTCLOResize=useVirtioGPU&&[effectiveEnv[@"VIM_VIRTIO_TCLO_RESIZE"] isEqual:@"1"];
        self.launchedWindowsGPU=gpuPref;
        self.launchedVirtIOGPUBackend=useVirtioGPU?virtioDXBackend:@"";
        self.launchedVirtIOTCLOResize=virtioTCLOResize;
        self.launchedDriverSignatureCompat=dseCompatMode;
        self.displayConnection.surfaceAllowsSoftwareFallback=useVirtioGPU;
        // Single-channel resize arbitration for VirtIO GPU (per VMwareResolutionSet.exe
        // adapter filter RE): default to native QEMU dpy_set_ui_info -> viogpuap so
        // TCLO doesn't spam failed Resolution_Set calls or race EDID. Set
        // VIM_VIRTIO_TCLO_RESIZE=1 only when a viogpu-aware TCLO helper is installed.
        self.vmwareTools.resolutionRequestsEnabled=(!useVirtioGPU||virtioTCLOResize);
        if(useVirtioGPU) {
            NSFileManager *gpuFM=NSFileManager.defaultManager;
            NSString *envGPURT=effectiveEnv[@"AERO_GPU_RUNTIME_DIR"];
            NSArray *gpuCandidates=@[
                envGPURT?:@"",
                [NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:@"Runtime"],
                [NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:@"Runtime/GPU"],
                [root stringByAppendingPathComponent:@"Build/GPU-arm64"]?:@""];
            for(NSString *cand in gpuCandidates) {
                if(!cand.length)continue;
                NSString *srv=[cand stringByAppendingPathComponent:@"libexec/virgl_render_server"];
                NSString *libDir=[cand stringByAppendingPathComponent:@"lib"];
                NSString *virgl=[libDir stringByAppendingPathComponent:@"libvirglrenderer.1.dylib"];
                if([gpuFM isExecutableFileAtPath:srv]&&[gpuFM isReadableFileAtPath:virgl]) {
                    resolvedVirtIOBase=cand;
                    resolvedVirtIORenderServer=srv;
                    NSString *angleLib=[cand stringByAppendingPathComponent:@"ANGLE.xcarchive/Products/usr/local/lib"];
                    NSString *angleLibAlt=[cand stringByAppendingPathComponent:@"lib/ANGLE.xcarchive/Products/usr/local/lib"];
                    if([gpuFM fileExistsAtPath:angleLib])
                        resolvedVirtIOLibPath=[NSString stringWithFormat:@"%@:%@",libDir,angleLib];
                    else if([gpuFM fileExistsAtPath:angleLibAlt])
                        resolvedVirtIOLibPath=[NSString stringWithFormat:@"%@:%@",libDir,angleLibAlt];
                    else
                        resolvedVirtIOLibPath=libDir;
                    NSString *kk=VIMResolveKosmicKrispLibraryInLibPaths(resolvedVirtIOLibPath);
                    if(![effectiveEnv[@"VIM_DISABLE_VENUS"] isEqual:@"1"]&&[gpuFM isReadableFileAtPath:kk]) {
                        resolvedVenusVulkanLib=kk;
                        virtioVenusActive=YES;
                    }
                    break;
                }
            }
            if(!resolvedVirtIOBase) {
                if(error)*error=VIMSessionError(VIMLocalized(@"session.missing-virtio-gpu-runtime", @"VirtIO GPU 3D runtime (virglrenderer / virgl_render_server) was not found. Switch Graphics Adapter back to VMware SVGA 3D or install the GPU runtime."));
                [self cleanUp];return NO;
            }
            self.launchedGuestDriverPath=VIMVirtIOGPUPackageDirectoryForGuest(self.machine.guest,root);
        }
        NSString *winMemory=isWinXP?[NSString stringWithFormat:@"%lu",(unsigned long)MAX((NSUInteger)512,MIN((NSUInteger)memory.integerValue,VIMXPMaximumMemoryMiB))]:memory;
        uint32_t initialRefreshMHz=VIMConfiguredRefreshRateMHz(self.machine.editableConfiguration,self.window.screen?:NSScreen.mainScreen);
        self.lastRequestedRefreshMHz=initialRefreshMHz;
        self.displayView.asynchronousDrawableAcquisition=YES;
        self.displayView.autoRefreshRate=[self.displayRefreshRate isEqual:@"auto"];
        self.displayView.targetRefreshRateHz=(initialRefreshMHz+500)/1000;
        self.displayView.adaptiveRefresh=self.displayAdaptiveRefresh;
        self.lastRequestedSize=initialPixels;
        if(self.dynamicResolutionEnabled)
            [self.displayConnection requestWidth:initialPixels.width height:initialPixels.height density:0];

        NSString *machineArg=hasProfile?[VIMWindowsMachineArgument(self.machine.guest,config) stringByAppendingString:@",vmport=on"]:
            (uefiWindows?@"q35,hpet=off,vmport=on":(isWinXP?@"pc,hpet=off,vmport=on,max-ram-below-4g=3G":@"pc,hpet=on,vmport=on"));
        baseArguments=[NSMutableArray arrayWithArray:@[
            @"-name",VIMOptionPath(self.machine.name),
            @"-L",bios,
            @"-machine",machineArg,
            @"-accel",(appleSilicon||emulation)?@"tcg,tb-size=2048,thread=multi":@"hvf",
            @"-cpu",cpu,
            @"-smp",[NSString stringWithFormat:@"%lu,sockets=1,cores=%lu,threads=1",(unsigned long)effectiveCPU,(unsigned long)effectiveCPU],
            @"-m",winMemory,
            @"-rtc",@"base=localtime",
            @"-nodefaults",
            @"-vga",stdVGA?@"std":@"none",
            @"-display",@"none"]];
        BOOL winUSB3=VIMWindowsUsesUSB3ForConfiguration(self.machine.guest,config);
        if(isWinXP)[baseArguments addObjectsFromArray:@[@"-global",@"apic-common.vapic=off"]];
        [baseArguments addObjectsFromArray:VIMWindowsUSBTopologyArgumentsForConfiguration(self.machine.guest,config)];
        if(winUSB3) {
            NSString *ptpSock=[self.runtimeDirectory stringByAppendingPathComponent:@"ptp.sock"];
            [baseArguments addObjectsFromArray:@[
                @"-chardev",[NSString stringWithFormat:@"socket,id=ptp0,path=%@,server=on,wait=off",VIMOptionPath(ptpSock)],
                @"-device",@"usb-ptp,id=touchpad,bus=xhci.0,port=8,chardev=ptp0"]];
            self.precisionTouchpad=[[VIMPrecisionTouchpad alloc] initWithSocketPath:ptpSock targetView:self.displayView];
            __weak VIMSession *ptpSession=self;
            self.precisionTouchpad.eligibilityGuard=^BOOL{
                VIMSession *s=ptpSession;
                return s&&s.displayView&&!s.expressInputLocked&&!s.displayView.relativeMouseMode;
            };
            self.precisionTouchpad.statusChangedHandler=^(uint8_t inputMode, uint8_t funcSwitches, uint32_t deliveredReports) {
                VIMSession *s=ptpSession;if(!s)return;
                [s.log writeData:[[NSString stringWithFormat:@"[ChimeraVM] Precision Touchpad: mode=0x%02x switches=0x%02x active=%s delivered=%u\n",
                    inputMode,funcSwitches,(inputMode==0x03&&(funcSwitches&0x01))?"yes":"no",deliveredReports]
                    dataUsingEncoding:NSUTF8StringEncoding]];
                [s publishDebugSessionSnapshot];
            };
            self.displayView.precisionTouchpadScrollHandler=^BOOL(NSEvent *event) {
                VIMSession *s=ptpSession;
                return s&&s.precisionTouchpad?[s.precisionTouchpad handleScrollWheelEvent:event]:NO;
            };
            self.displayView.precisionTouchpadGestureHandler=^BOOL(NSEvent *event) {
                VIMSession *s=ptpSession;
                return s&&s.precisionTouchpad?[s.precisionTouchpad handleGestureEvent:event]:NO;
            };
            self.displayView.precisionTouchpadSuppressRightClickHandler=^BOOL(NSEvent *event) {
                VIMSession *s=ptpSession;
                return s&&s.precisionTouchpad?[s.precisionTouchpad shouldSuppressSynthesizedRightClick:event]:NO;
            };
            self.displayView.precisionTouchpadCancelHandler=^{
                VIMSession *s=ptpSession;
                [s.precisionTouchpad cancelActiveGesture];
            };
        }
        NSUInteger winVRAMMiB=VIMWindowsEffectiveVRAMMiBForHostMemory(self.machine.guest,config,VIMWindowsHostPhysicalMemoryMiB(),effectiveEnv);
        self.launchedWindowsVRAMMiB=winVRAMMiB;
        [baseArguments addObjectsFromArray:VIMWindowsDisplayGlobalArgumentsForVRAM(winChipset,gpuPref,useVirtioGPU,winVRAMMiB)];
        if(useVirtioGPU) {
            NSString *hostMemArg=VIMWindowsHostMemArgument(winVRAMMiB);
            [baseArguments addObjectsFromArray:@[
                @"-device",[NSString stringWithFormat:@"virtio-vga-gl,id=video0,hostmem=%@,blob=true,neptune=true%@,xres=%lu,yres=%lu,refresh_rate=%u",
                    hostMemArg,
                    virtioVenusActive?@",venus=true":@"",
                    (unsigned long)initialPixels.width,(unsigned long)initialPixels.height,initialRefreshMHz]]];
            gpuLaunchLog=[NSString stringWithFormat:@"Graphics backend: VirtIO GPU 3D (Neptune%@%@; vram=%@; resize=%@; runtime=%@; driver=%@)",
                virtioVenusActive?@" + Venus/KosmicKrisp":@"",
                [virtioDXBackend isEqual:@"auto"]?@"":([NSString stringWithFormat:@", dx=%@",virtioDXBackend]),
                hostMemArg,
                virtioTCLOResize?@"tclo-opt-in":@"virtio-display",
                resolvedVirtIOBase,
                self.launchedGuestDriverPath?:@"not bundled"];
        } else if(!stdVGA) {
            [baseArguments addObjectsFromArray:@[
                @"-device",isWinXP?@"vmware-svga,vgpu=9,vgamem_mb=64":@"vmware-svga,vgpu=11,vgamem_mb=256"]];
            gpuLaunchLog=@"Graphics backend: VMware SVGA 3D (DXVK/MoltenVK)";
        } else {
            gpuLaunchLog=@"Graphics backend: Standard VGA";
        }
        dseLaunchLog=[NSString stringWithFormat:@"HVDBT DSE compat: %@ (LC_HVDBT_DSE_COMPAT=%@)",dseCompatMode,VIMDriverSignatureCompatEnvValue(dseCompatMode)];
        BOOL wantTPM=uefiWindows&&[config[@"TPMEnabled"] boolValue];
        if(wantTPM) {
            NSFileManager *tpmFM=NSFileManager.defaultManager;
            NSArray *swtpmCandidates=@[
                [NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:@"Runtime/libexec/swtpm"],
                [NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:@"Runtime/bin/swtpm"],
                [root stringByAppendingPathComponent:@"Build/GPU-arm64/libexec/swtpm"]?:@"",
                @"/opt/homebrew/bin/swtpm",
                @"/usr/local/bin/swtpm"];
            NSString *swtpmBin=nil;
            for(NSString *cand in swtpmCandidates) {
                if([tpmFM isExecutableFileAtPath:cand]){swtpmBin=cand;break;}
            }
            if(!swtpmBin) {
                if(error)*error=VIMSessionError(VIMLocalized(@"session.swtpm-missing", @"Virtual TPM 2.0 is enabled, but the swtpm helper binary was not found."));
                [self cleanUp];return NO;
            }
            NSURL *tpmDirURL=[self.machine.URL URLByAppendingPathComponent:@"State/tpm" isDirectory:YES];
            NSError *tpmDirErr=nil;
            if(![tpmFM createDirectoryAtURL:tpmDirURL withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions:@0700} error:&tpmDirErr]) {
                if(error)*error=VIMSessionError([NSString stringWithFormat:VIMLocalized(@"session.swtpm-state-dir-failed", @"Could not prepare the virtual TPM directory: %@"),tpmDirErr.localizedDescription?:@"unknown error"]);
                [self cleanUp];return NO;
            }
            struct stat tpmDirSt;
            if(lstat(tpmDirURL.fileSystemRepresentation,&tpmDirSt)!=0||!S_ISDIR(tpmDirSt.st_mode)||tpmDirSt.st_uid!=getuid()||
               chmod(tpmDirURL.fileSystemRepresentation,0700)!=0) {
                if(error)*error=VIMSessionError(VIMLocalized(@"session.swtpm-state-dir-unsafe", @"The virtual TPM directory must be a private folder owned by your Mac account."));
                [self cleanUp];return NO;
            }
            // Never unlink swtpm's .lock so concurrent starters serialize on the same inode; probe with non-blocking flock.
            NSURL *staleLockURL=[tpmDirURL URLByAppendingPathComponent:@".lock"];
            int tpmLockFD=open(staleLockURL.fileSystemRepresentation,O_RDWR|O_NOFOLLOW|O_CLOEXEC);
            if(tpmLockFD>=0) {
                if(flock(tpmLockFD,LOCK_EX|LOCK_NB)!=0) {
                    close(tpmLockFD);
                    if(error)*error=VIMSessionError(VIMLocalized(@"session.swtpm-state-locked", @"Virtual TPM state is already in use by another swtpm process."));
                    [self cleanUp];return NO;
                }
                close(tpmLockFD);
            }
            NSString *swtpmSock=[self.runtimeDirectory stringByAppendingPathComponent:@"swtpm.sock"];
            if([swtpmSock rangeOfString:@","].location!=NSNotFound) {
                if(error)*error=VIMSessionError(VIMLocalized(@"session.swtpm-socket-invalid", @"Could not create a valid virtual TPM control socket path."));
                [self cleanUp];return NO;
            }
            unlink(swtpmSock.fileSystemRepresentation);
            NSString *swtpmLogPath=[self.runtimeDirectory stringByAppendingPathComponent:@"swtpm.log"];
            int swtpmLogFD=open(swtpmLogPath.fileSystemRepresentation,O_WRONLY|O_CREAT|O_TRUNC|O_NOFOLLOW|O_CLOEXEC,0600);
            NSFileHandle *swtpmLogHandle=(swtpmLogFD>=0)?[[NSFileHandle alloc] initWithFileDescriptor:swtpmLogFD closeOnDealloc:YES]:nil;
            NSTask *swtpm=[NSTask new];
            swtpm.executableURL=[NSURL fileURLWithPath:swtpmBin];
            swtpm.currentDirectoryURL=tpmDirURL;
            NSString *swtpmLibDir=[swtpmBin.stringByDeletingLastPathComponent.stringByDeletingLastPathComponent stringByAppendingPathComponent:@"lib"];
            if([tpmFM fileExistsAtPath:swtpmLibDir]) {
                NSMutableDictionary *swtpmEnv=[NSProcessInfo.processInfo.environment mutableCopy];
                NSString *prev=swtpmEnv[@"DYLD_FALLBACK_LIBRARY_PATH"];
                swtpmEnv[@"DYLD_FALLBACK_LIBRARY_PATH"]=prev.length?[NSString stringWithFormat:@"%@:%@",swtpmLibDir,prev]:swtpmLibDir;
                swtpm.environment=swtpmEnv;
            }
            swtpm.arguments=@[
                @"socket",@"--tpm2",@"--tpmstate",@"dir=.,mode=0600",
                @"--ctrl",[NSString stringWithFormat:@"type=unixio,path=%@,terminate",swtpmSock],
                @"--flags",@"not-need-init"];
            swtpm.standardInput=[NSFileHandle fileHandleWithNullDevice];
            swtpm.standardOutput=swtpmLogHandle?:[NSFileHandle fileHandleWithNullDevice];
            swtpm.standardError=swtpmLogHandle?:[NSFileHandle fileHandleWithNullDevice];
            NSError *swtpmLaunchErr=nil;
            if(![swtpm launchAndReturnError:&swtpmLaunchErr]) {
                swtpmLogHandle=nil;
                if(error)*error=VIMSessionError([NSString stringWithFormat:VIMLocalized(@"session.swtpm-launch-failed", @"Could not start the virtual TPM 2.0 helper: %@"),swtpmLaunchErr.localizedDescription?:@"unknown error"]);
                [self cleanUp];return NO;
            }
            swtpmLogHandle=nil;
            self.swtpmTask=swtpm;
            self.swtpmSocketPath=swtpmSock;
            BOOL sockReady=NO;
            NSDate *readyDeadline=[NSDate dateWithTimeIntervalSinceNow:2.0];
            while([readyDeadline timeIntervalSinceNow]>0) {
                struct stat sockSt;
                if(lstat(swtpmSock.fileSystemRepresentation,&sockSt)==0&&S_ISSOCK(sockSt.st_mode)) {
                    usleep(20000);
                    sockReady=swtpm.isRunning;
                    break;
                }
                if(!swtpm.isRunning)break;
                usleep(10000);
            }
            if(!sockReady) {
                NSString *detail=[NSString stringWithContentsOfFile:swtpmLogPath encoding:NSUTF8StringEncoding error:nil];
                detail=[detail stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
                if(detail.length>400)detail=[detail substringToIndex:400];
                NSString *reason=detail.length?detail:(!swtpm.isRunning?[NSString stringWithFormat:@"exit %d",swtpm.terminationStatus]:@"timed out waiting for control socket");
                if(error)*error=VIMSessionError([NSString stringWithFormat:VIMLocalized(@"session.swtpm-launch-failed", @"Could not start the virtual TPM 2.0 helper: %@"),reason]);
                [self cleanUp];return NO;
            }
            [baseArguments addObjectsFromArray:@[
                @"-chardev",[NSString stringWithFormat:@"socket,id=chrtpm,path=%@",swtpmSock],
                @"-tpmdev",@"emulator,id=tpm0,chardev=chrtpm",
                @"-device",@"tpm-crb,tpmdev=tpm0"]];
            self.tpmDeviceAttached=YES;
            tpmLaunchLog=[NSString stringWithFormat:@"Virtual TPM 2.0: enabled (swtpm pid %d, tpm-crb)",swtpm.processIdentifier];
        }
        BOOL passPowerStatus=VIMGuestSupportsBatteryPassthrough(self.machine.guest)&&[config[@"PassPowerStatus"] boolValue]&&VIMHostHasInternalBattery();
        if(windowsGuest) {
            [baseArguments addObjectsFromArray:@[
                @"-smbios",@"type=1,manufacturer=VMware,product=VMware Virtual Platform"]];
        }
        if(passPowerStatus) {
            [baseArguments addObjectsFromArray:@[
                @"-device",@"acpi-battery,id=acpi-battery0"]];
        }
        if(uefiWindows) {
            NSString *ovmf=config[@"UEFIFirmware"];
            NSArray *ovmfCandidates=@[
                ovmf?:@"",
                [NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:@"Runtime/Firmware/OVMF_CODE.fd"],
                [bios stringByAppendingPathComponent:@"OVMF_CODE.fd"],
                root.length?[root stringByAppendingPathComponent:@"prebuilt/firmware/OVMF_CODE.fd"]:@""];
            BOOL ia32=[firmwareMode isEqual:@"uefi32"];
            if(ia32)ovmfCandidates=@[
                [NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:@"Runtime/Firmware/OVMF_IA32_CODE.fd"],
                root.length?[root stringByAppendingPathComponent:@"prebuilt/firmware/OVMF_IA32_CODE.fd"]:@"",
                root.length?[root stringByAppendingPathComponent:@"Build/ntdeploy/OVMF_IA32_CODE.fd"]:@""];
            NSString *foundOVMF=nil;
            for(NSString *cand in ovmfCandidates) {
                if(cand.length&&[NSFileManager.defaultManager fileExistsAtPath:cand]){foundOVMF=cand;break;}
            }
            if(!foundOVMF&&ia32) {
                if(error)*error=VIMSessionError(@"Missing OVMF_IA32_CODE.fd for 32-bit UEFI.");
                [self cleanUp];return NO;
            }
            if(!foundOVMF) {
                if(error)*error=VIMSessionError(VIMLocalized(@"session.missing-ovmf-firmware", @"This app is missing OVMF_CODE.fd firmware. Rebuild or reinstall the complete app."));
                [self cleanUp];return NO;
            }
            [baseArguments addObjectsFromArray:@[
                @"-drive",[NSString stringWithFormat:@"if=pflash,format=raw,readonly=on,file=%@",VIMOptionPath(foundOVMF)]]];
            if(ia32) {
                NSURL *vars=[self.machine.URL URLByAppendingPathComponent:@"State/OVMF_IA32_VARS.fd"];
                NSString *seed=[foundOVMF.stringByDeletingLastPathComponent stringByAppendingPathComponent:@"OVMF_IA32_VARS.fd"];
                NSFileManager *fm=NSFileManager.defaultManager;
                if(![fm fileExistsAtPath:vars.path]&&![fm copyItemAtPath:seed toPath:vars.path error:error]) {
                    [self cleanUp];return NO;
                }
                NSDictionary *attrs=[fm attributesOfItemAtPath:vars.path error:error];
                if(![attrs[NSFileType] isEqual:NSFileTypeRegular]||[attrs[NSFileReferenceCount] unsignedIntegerValue]!=1||
                   [attrs fileSize]!=[[fm attributesOfItemAtPath:seed error:nil] fileSize]) {
                    if(error)*error=VIMSessionError(@"Invalid IA32 firmware variable store.");
                    [self cleanUp];return NO;
                }
                [baseArguments addObjectsFromArray:@[@"-drive",[NSString stringWithFormat:@"if=pflash,format=raw,file=%@",VIMOptionPath(vars.path)]]];
            } else {
                NSString *seed=[foundOVMF.stringByDeletingLastPathComponent stringByAppendingPathComponent:@"OVMF_VARS.fd"];
                NSFileManager *fm=NSFileManager.defaultManager;
                NSURL *vars=[self.machine.URL URLByAppendingPathComponent:@"State/OVMF_VARS.fd"];
                BOOL seedExists=[fm fileExistsAtPath:seed];
                if(![fm fileExistsAtPath:vars.path]&&seedExists&&![fm copyItemAtPath:seed toPath:vars.path error:error]) {
                    [self cleanUp];return NO;
                }
                BOOL varsAttached=NO;
                if([fm fileExistsAtPath:vars.path]) {
                    NSDictionary *attrs=[fm attributesOfItemAtPath:vars.path error:nil];
                    unsigned long long size=[attrs fileSize];
                    BOOL sizeValid=seedExists?(size==[[fm attributesOfItemAtPath:seed error:nil] fileSize]):(size>=131072ULL&&size<=16ULL*1024ULL*1024ULL);
                    if([attrs[NSFileType] isEqual:NSFileTypeRegular]&&[attrs[NSFileReferenceCount] unsignedIntegerValue]==1&&sizeValid) {
                        [baseArguments addObjectsFromArray:@[@"-drive",[NSString stringWithFormat:@"if=pflash,format=raw,file=%@",VIMOptionPath(vars.path)]]];
                        varsAttached=YES;
                    }
                }
                if([config[@"SecureBootEnabled"] boolValue]) {
                    if(!varsAttached) {
                        if(error)*error=VIMSessionError(VIMLocalized(@"session.secure-boot-vars-missing", @"Secure Boot is enabled, but OVMF_VARS.fd is missing or invalid. Restore the firmware variable store or disable Secure Boot."));
                        [self cleanUp];return NO;
                    }
                    tpmLaunchLog=[NSString stringWithFormat:@"%@; SecureBoot requested (requires enrolled PK/KEK/DB in OVMF_VARS.fd)",tpmLaunchLog?:@"UEFI Secure Boot"];
                } else if(!varsAttached&&!seedExists) {
                    tpmLaunchLog=[NSString stringWithFormat:@"%@; OVMF_VARS.fd not bundled (booting without persistent UEFI variable store)",tpmLaunchLog?:@"UEFI"];
                }
            }
            if(self.bootToFirmwareOnStart) {
                [baseArguments addObjectsFromArray:@[@"-boot",@"menu=on,splash-time=5000"]];
            }
        } else if(windowsGuest&&self.bootToFirmwareOnStart) {
            // SeaBIOS boot menu: remap the trigger key from ESC (0x01) to F2 (BIOS INT 16h
            // scancode 0x3c = '<') via fw_cfg etc/boot-menu-key so repeated F2 presses from
            // firmwareBootTimer open the menu idempotently (unlike ESC, which cancels once open).
            [baseArguments addObjectsFromArray:@[
                @"-boot",@"menu=on,splash-time=3000",
                @"-fw_cfg",@"name=etc/boot-menu-key,string=<",
                @"-fw_cfg",@"name=etc/boot-menu-message,string=\nPress F2 for boot menu.\n"]];
        }
        if(hasProfile&&!useVirtioBlk) {
            NSString *driveOpt=[diskFormat isEqual:@"raw"]?
                [NSString stringWithFormat:@"id=system,if=none,format=raw,cache=writeback,file=%@",path(@"Disk")]:
                [NSString stringWithFormat:@"id=system,if=none,format=qcow2,l2-cache-size=16M,refcount-cache-size=4M,discard=unmap,detect-zeroes=unmap,file=%@",path(@"Disk")];
            [baseArguments addObjectsFromArray:@[@"-drive",driveOpt]];
            [baseArguments addObjectsFromArray:VIMWindowsSystemDiskDeviceArgumentsWithBootIndex(winChipset,winStorageBus,@"system",VIMWindowsSystemDiskBootIndex(winFirmware))];
        } else if(useIDE) {
            NSString *driveOpt=[diskFormat isEqual:@"raw"]?
                [NSString stringWithFormat:@"id=system,if=none,format=raw,cache=writeback,file=%@",path(@"Disk")]:
                [NSString stringWithFormat:@"id=system,if=none,format=qcow2,l2-cache-size=16M,refcount-cache-size=4M,discard=unmap,detect-zeroes=unmap,file=%@",path(@"Disk")];
            [baseArguments addObjectsFromArray:@[
                @"-drive",driveOpt,
                @"-device",@"ide-hd,id=system-disk,bus=ide.0,unit=0,drive=system,bootindex=0"]];
        } else if(useNVMe) {
            NSString *driveOpt=[diskFormat isEqual:@"raw"]?
                [NSString stringWithFormat:@"id=system,if=none,format=raw,cache=writeback,file=%@",path(@"Disk")]:
                [NSString stringWithFormat:@"id=system,if=none,format=qcow2,l2-cache-size=16M,refcount-cache-size=4M,discard=unmap,detect-zeroes=unmap,file=%@",path(@"Disk")];
            [baseArguments addObjectsFromArray:@[
                @"-drive",driveOpt,
                @"-device",@"nvme,id=system-disk,drive=system,serial=VIMWIN0001,bootindex=1"]];
        } else if(useVirtioBlk) {
            NSString *driveOpt=[diskFormat isEqual:@"raw"]?
                [NSString stringWithFormat:@"id=system,if=none,format=raw,cache=writeback,file=%@",path(@"Disk")]:
                [NSString stringWithFormat:@"id=system,if=none,format=qcow2,l2-cache-size=16M,refcount-cache-size=4M,discard=unmap,detect-zeroes=unmap,file=%@",path(@"Disk")];
            [baseArguments addObjectsFromArray:@[
                @"-object",@"iothread,id=iothread0,poll-max-ns=4096",
                @"-drive",driveOpt,
                @"-device",uefiWindows?@"virtio-blk-pci,id=system-disk,drive=system,bootindex=1,iothread=iothread0,num-queues=1":
                    @"virtio-blk-pci,id=system-disk,drive=system,bootindex=0,iothread=iothread0"]];
        } else {
            NSString *driveOpt=[diskFormat isEqual:@"raw"]?
                [NSString stringWithFormat:@"id=system,if=none,format=raw,cache=writeback,file=%@",path(@"Disk")]:
                [NSString stringWithFormat:@"id=system,if=none,format=qcow2,l2-cache-size=16M,refcount-cache-size=4M,discard=unmap,detect-zeroes=unmap,file=%@",path(@"Disk")];
            [baseArguments addObjectsFromArray:@[
                @"-device",@"ahci,id=ahci0",
                @"-drive",driveOpt,
                @"-device",@"ide-hd,id=system-disk,bus=ahci0.0,drive=system,bootindex=0,rotation_rate=1"]];
        }
        if(!isWinXP) {
            NSString *qgaPath=[self.runtimeDirectory stringByAppendingPathComponent:@"guest-agent"];
            struct stat qgaStat;
            if(lstat(qgaPath.fileSystemRepresentation,&qgaStat)==0&&qgaStat.st_uid==getuid()&&S_ISSOCK(qgaStat.st_mode))
                unlink(qgaPath.fileSystemRepresentation);
            self.debugQGAPath=qgaPath;
            [baseArguments addObjectsFromArray:@[
                @"-device",@"virtio-rng-pci",
                @"-device",@"virtio-serial-pci,id=guestserial",
                @"-chardev",[NSString stringWithFormat:@"socket,id=qga0,path=%@,server=on,wait=off",VIMOptionPath(qgaPath)],
                @"-device",@"virtserialport,bus=guestserial.0,chardev=qga0,name=org.qemu.guest_agent.0"]];
        }
        [baseArguments addObjectsFromArray:@[
            @"-device",[NSString stringWithFormat:@"%@,id=ethernet,netdev=net0,mac=%@",
                VIMNetworkDeviceModel(self.machine.guest,config),mac],
            @"-netdev",network,
            @"-qmp",[NSString stringWithFormat:@"unix:%@,server=on,wait=off",qmp],
            @"-chardev",[NSString stringWithFormat:@"socket,id=debugqmp,path=%@,server=on,wait=off",VIMOptionPath(debugQMP)],
            @"-mon",@"chardev=debugqmp,mode=control",
            @"-serial",[NSString stringWithFormat:@"file:%@",[self.machine.URL.path stringByAppendingPathComponent:@"State/serial.log"]],
            @"-chardev",[NSString stringWithFormat:@"socket,id=vagagent,path=%@,server=on,wait=off",
                VIMOptionPath([self.runtimeDirectory stringByAppendingPathComponent:@"win-agent"])],
            @"-device",@"isa-serial,chardev=vagagent,index=1",
            @"-monitor",@"none",
            @"-action",@"reboot=shutdown"]];
        self.ephemeralUpdatesSlot=NSNotFound;
        self.virtioFsDeviceAttached=NO;
        self.virtioFsSharesGeneration=0;
        self.virtioFsFallbackActive=NO;
        if(VIMSharedFoldersEnabled()&&VIMWindowsShouldAttachVirtioFS(self.machine.guest,config)) {
            NSArray *initFolders=VIMActiveWindowsShares(config);
            NSError *vfsJsonErr=nil;
            if([self writeVirtioFSSharesJSONForFolders:initFolders error:&vfsJsonErr]) {
                NSString *sharesPath=[self.runtimeDirectory stringByAppendingPathComponent:@"virtiofs-shares.json"];
                [baseArguments addObjectsFromArray:@[
                    @"-device",[NSString stringWithFormat:@"virtio-fs-pci,id=vag_virtiofs0,tag=vag_shares,num-request-queues=4,queue-size=1024,num-workers=16,shares-file=%@",VIMOptionPath(sharesPath)]]];
                self.virtioFsDeviceAttached=YES;
            } else {
                [self.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] Warning: could not write virtiofs-shares.json (%@); falling back to WebDAV.\n",vfsJsonErr.localizedDescription?:@"unknown"] dataUsingEncoding:NSUTF8StringEncoding]];
            }
        }
        if(VIMWindowsAutoDisplayScalingEnabled(config)) {
            uint32_t desiredDPI=VIMWindowsDesiredDPIForConfiguration(self.machine.guest,config,self.retinaEnabled,VIMEffectiveBackingScale(self.window));
            [baseArguments addObjectsFromArray:@[@"-smbios",[NSString stringWithFormat:@"type=11,value=VAG_DPI=%u",desiredDPI]]];
        }
        [baseArguments addObjectsFromArray:@[@"-smbios",[NSString stringWithFormat:@"type=11,value=VAG_MOUSE_ACCEL=%d",self.machine.relativeMouseRawInputEnabled?0:1]]];
        if(hasProfile||config[@"AudioDevice"]) {
            NSString *winAudio=VIMWindowsAudioDevice(self.machine.guest,config);
            if(!config[@"AudioEnabled"]||[config[@"AudioEnabled"] boolValue]) {
                NSMutableString *audio=[NSMutableString stringWithString:@"sdl,id=audio0"];
                [audio appendFormat:@",out.frequency=%lu",(unsigned long)VIMHostOutputSampleRate(VIMAudioSelection(config,NO))];
                [audio appendFormat:@",in.frequency=%lu",(unsigned long)VIMHostInputSampleRate(audioInput)];
                if([audioInput isEqual:@"disabled"])[audio appendString:@",in.voices=0"];
                if([VIMAudioSelection(config,NO) isEqual:@"disabled"])[audio appendString:@",out.voices=0"];
                [baseArguments addObjectsFromArray:@[@"-audiodev",audio]];
                [baseArguments addObjectsFromArray:VIMWindowsAudioDeviceArgumentsForConfiguration(self.machine.guest,config,winAudio,[audioInput isEqual:@"disabled"])];
            }
        } else if(!config[@"AudioEnabled"]||[config[@"AudioEnabled"] boolValue]) {
            [baseArguments addObjectsFromArray:@[
                @"-audiodev",@"coreaudio,id=audio0,out.buffer-length=46440,out.buffer-count=8"]];
            if(isWinXP) {
                [baseArguments addObjectsFromArray:@[@"-device",@"AC97,id=sound0,audiodev=audio0"]];
            } else {
                NSString *hdaAudio=@"hda-output,bus=hda.0,audiodev=audio0";
                if(uefiWindows)
                    [baseArguments addObjectsFromArray:@[@"-device",@"ich9-intel-hda,id=hda,msi=on",@"-device",hdaAudio]];
                else
                    [baseArguments addObjectsFromArray:@[@"-device",@"intel-hda,id=hda,msi=auto",@"-device",hdaAudio]];
            }
        }
        if(config[@"NetworkConnected"]&&![config[@"NetworkConnected"] boolValue])VIMEnsureStartPausedFlag(baseArguments,&hasStartPausedFlag);
        NSString *optical=config[@"OpticalMedia"];
        NSError *opticalFailure=nil;
        NSString *opticalFormat=optical.length?VIMOpticalImageFormat(optical,&opticalFailure):nil;
        if(optical.length&&!opticalFormat) {
            if([opticalFailure.domain isEqual:NSPOSIXErrorDomain]&&(opticalFailure.code==ENOENT||opticalFailure.code==ENOTDIR)) {
                unavailableImages[@0]=optical;optical=nil;
            } else {
                if(error)*error=VIMFriendlyDiscImageError(optical,opticalFailure);
                [self cleanUp];return NO;
            }
        }
        self.autoMountedOpticalPath=nil;
        if(!self.expressState.isActive&&useVirtioGPU&&!isWinXP&&!optical.length&&!unavailableImages[@0]&&self.launchedGuestDriverPath.length) {
            NSString *knownArch=VIMKnownWindowsArchitecture(self.machine.guest,config);
            if([knownArch isEqual:@"x86"]) {
                gpuLaunchLog=[gpuLaunchLog stringByAppendingString:@"; driver-iso-skipped=x86-unsupported"];
            } else {
                NSString *pkgSub=VIMVirtIOGPUPackageSubdirForGuest(self.machine.guest);
                NSError *isoErr=nil;
                NSString *driverISO=pkgSub.length?VIMBuildVirtIOGPUDriverISO(self.launchedGuestDriverPath,pkgSub,nil,&isoErr):nil;
                if(driverISO.length) {
                    optical=driverISO;
                    opticalFormat=@"raw";
                    self.autoMountedOpticalPath=driverISO;
                    gpuLaunchLog=[gpuLaunchLog stringByAppendingFormat:@"; driver-iso=%@",driverISO.lastPathComponent];
                } else {
                    gpuLaunchLog=[gpuLaunchLog stringByAppendingFormat:@"; driver-iso-skipped=%@",isoErr.localizedDescription?:@"build failed"];
                }
            }
        }
        NSUInteger winCDROMBootIndex=hasProfile?VIMWindowsCDROMBootIndex(winFirmware):(uefiWindows?2:1);
        BOOL diskImage=[opticalFormat isEqual:@"dmg"];
        NSString *opticalDrive=optical.length&&!diskImage?[NSString stringWithFormat:@"id=cdrom,if=none,media=cdrom,format=%@,readonly=on,file.locking=off,file=%@",opticalFormat,VIMOptionPath(optical)]:@"id=cdrom,if=none,media=cdrom,readonly=on";
        [baseArguments addObjectsFromArray:@[@"-drive",opticalDrive,@"-device",[NSString stringWithFormat:@"ide-cd,id=cdrom-device,bus=ide.1,unit=0,drive=cdrom,bootindex=%lu",(unsigned long)winCDROMBootIndex]]];
        // Never attach an empty USB removable-image disk to Windows guests at boot:
        // XP text-mode setup enumerates USB mass storage before IDE and assigns it
        // C:\ (pushing Windows onto F:\WINDOWS and triggering c0000013 no-media
        // dialogs). Attach Slot-0 removable-image at boot only for an actual .dmg,
        // and hot-create it on demand via ensureImageDevice:format:completion:.
        BOOL windowsSlot0ImageAttached=diskImage;
        if(windowsSlot0ImageAttached) {
            NSString *imageDrive=diskImage?[NSString stringWithFormat:@"id=removable-image,if=none,media=disk,format=dmg,readonly=on,file.locking=off,file=%@",VIMOptionPath(optical)]:@"id=removable-image,if=none,media=disk,readonly=on";
            [baseArguments addObjectsFromArray:@[@"-drive",imageDrive,@"-device",[NSString stringWithFormat:@"usb-bot,id=image-usb,bus=%@,port=%lu",VIMImageUSBBusForConfiguration(self.machine.guest,config),(unsigned long)VIMImageUSBPortForConfiguration(self.machine.guest,config,0)],@"-device",@"scsi-hd,id=image-device,bus=image-usb.0,drive=removable-image,removable=on,logical_block_size=512,physical_block_size=512"]];
        }
        NSString *expressISOPath=VIMWindowsResolveAuxMediaPath(self.machine.URL.path,config[@"ExpressSetupISO"]);
        if(expressISOPath.length&&[NSFileManager.defaultManager isReadableFileAtPath:expressISOPath]) {
            [baseArguments addObjectsFromArray:@[
                @"-drive",[NSString stringWithFormat:@"id=express-setup,if=none,media=cdrom,format=raw,readonly=on,file.locking=off,file=%@",VIMOptionPath(expressISOPath)],
                @"-device",VIMWindowsExpressISODeviceArgument(winChipset,@"express-setup")]];
            self.expressSetupISOAttached=YES;
        }
        NSString *expressFloppyPath=VIMWindowsResolveAuxMediaPath(self.machine.URL.path,config[@"ExpressFloppy"]);
        if(expressFloppyPath.length&&[NSFileManager.defaultManager isReadableFileAtPath:expressFloppyPath]) {
            [baseArguments addObjectsFromArray:@[
                @"-drive",[NSString stringWithFormat:@"id=express-floppy,if=none,format=raw,readonly=on,file.locking=off,file=%@",VIMOptionPath(expressFloppyPath)]]];
            [baseArguments addObjectsFromArray:VIMWindowsExpressFloppyDeviceArguments(winChipset,@"express-floppy")];
            self.expressFloppyAttached=YES;
        }
        if(!self.expressSetupISOAttached&&!self.expressFloppyAttached) {
            if(VIMShouldAttachWin11UnattendISO(self.machine.guest,config,optical,NSProcessInfo.processInfo.environment)) {
                NSString *unattendISO=[self.runtimeDirectory stringByAppendingPathComponent:@"win11-unattend.iso"];
                NSError *unattendError=nil;
                if(VIMWriteWin11UnattendISO(unattendISO,&unattendError)) {
                    [baseArguments addObjectsFromArray:@[
                        @"-drive",[NSString stringWithFormat:@"id=win11-unattend,if=none,media=cdrom,format=raw,readonly=on,file=%@",VIMOptionPath(unattendISO)],
                        @"-device",@"ide-cd,id=win11-unattend-device,bus=ide.2,drive=win11-unattend"]];
                    win11UnattendLog=@"Win11 AutoUnattend: attached Autounattend.xml helper ISO on ide.2 (TPM/SecureBoot/RAM/CPU/Storage bypass + interactive local account OOBE)";
                } else {
                    win11UnattendLog=[NSString stringWithFormat:@"Win11 AutoUnattend: failed to stage helper ISO (%@)",unattendError.localizedDescription?:@"unknown error"];
                }
            }
            if(VIMShouldAttachXPUnattendFloppy(self.machine.guest,config,optical,NSProcessInfo.processInfo.environment)) {
                NSString *unattendFloppy=[self.runtimeDirectory stringByAppendingPathComponent:@"xp-unattend.img"];
                NSError *unattendError=nil;
                BOOL mergedISO=NO;
                if(VIMWriteXPUnattendFloppy(unattendFloppy,optical,&mergedISO,&unattendError)) {
                    [baseArguments addObjectsFromArray:@[
                        @"-drive",[NSString stringWithFormat:@"id=xp-unattend,if=none,format=raw,readonly=on,file=%@",VIMOptionPath(unattendFloppy)],
                        @"-device",@"floppy,unit=0,drive=xp-unattend"]];
                    xpUnattendLog=mergedISO
                        ? @"XP AutoUnattend: attached virtual FAT12 floppy A:\\WINNT.SIF (merged ISO WINNT.SIF + aligned NTFS LeaveAlone)"
                        : @"XP AutoUnattend: attached virtual FAT12 floppy A:\\WINNT.SIF (DefaultHide + aligned NTFS LeaveAlone)";
                } else {
                    xpUnattendLog=[NSString stringWithFormat:@"XP AutoUnattend: failed to stage helper floppy (%@)",unattendError.localizedDescription?:@"unknown error"];
                }
            }
        }
        self.insertedMediaPath=optical?:@"";self.insertedMediaFormat=opticalFormat;
        {uint64_t dev=0,ino=0;VIMFileIdentity(optical,&dev,&ino);self.insertedMediaDev=dev;self.insertedMediaInode=ino;}
        self.additionalMedia=[NSMutableDictionary new];
        self.imageDevices=[NSMutableSet new];
        if(windowsSlot0ImageAttached)[self.imageDevices addObject:@0];
        for(NSUInteger slot=1;slot<VIMImageSlotCount;slot++) {
            NSString *slotPath=VIMImageSlotPath(config,slot);NSError *failure=nil;
            NSString *slotFormat=slotPath.length?VIMOpticalImageFormat(slotPath,&failure):nil;
            if(failure) {
                if([failure.domain isEqual:NSPOSIXErrorDomain]&&(failure.code==ENOENT||failure.code==ENOTDIR)) {
                    unavailableImages[@(slot)]=slotPath;slotPath=@"";
                } else {
                    if(error)*error=VIMFriendlyDiscImageError(slotPath,failure);
                    [self cleanUp];return NO;
                }
            }
            if(slotPath.length) {
                self.additionalMedia[@(slot)]=@{@"Path":slotPath,@"Format":slotFormat};
                BOOL opticalSlot=![slotFormat isEqual:@"dmg"];
                NSString *backend=[NSString stringWithFormat:@"image-backend-%lu",(unsigned long)slot];
                NSString *drive=[NSString stringWithFormat:@"id=%@,if=none,media=%@,readonly=on,format=%@,file.locking=off,file=%@",
                    backend,opticalSlot?@"cdrom":@"disk",slotFormat,VIMOptionPath(slotPath)];
                [baseArguments addObjectsFromArray:@[@"-drive",drive]];
                NSString *transport=[NSString stringWithFormat:@"image-usb-%lu",(unsigned long)slot];
                NSString *device=opticalSlot?
                    [NSString stringWithFormat:@"scsi-cd,id=%@,bus=%@.0,drive=%@",
                        VIMImageSlotDevice(slot,slotFormat),transport,backend]:
                    [NSString stringWithFormat:@"scsi-hd,id=%@,bus=%@.0,drive=%@,removable=on,logical_block_size=512,physical_block_size=512",
                        VIMImageSlotDevice(slot,slotFormat),transport,backend];
                [baseArguments addObjectsFromArray:@[@"-device",[NSString stringWithFormat:@"usb-bot,id=%@,bus=%@,port=%lu",
                    transport,VIMImageUSBBusForConfiguration(self.machine.guest,config),(unsigned long)VIMImageUSBPortForConfiguration(self.machine.guest,config,slot)],@"-device",device]];
                [self.imageDevices addObject:@(slot)];
            }
        }
        self.task.arguments=baseArguments;
    } else {
    baseArguments=[NSMutableArray arrayWithArray:@[@"-name",VIMOptionPath(self.machine.name),@"-L",bios,@"-machine",@"q35,i8042=off",@"-accel",(appleSilicon||emulation)?@"tcg,thread=multi":@"hvf",
        // v1 does not implement reliable S3/S4 resume. Do not advertise these
        // states to macOS in the first place; pmset sleep=0 remains a second
        // safeguard, rather than the sole defense against an idle timer.
        @"-global",@"ICH9-LPC.disable_s3=1",@"-global",@"ICH9-LPC.disable_s4=1",
        @"-cpu",cpu,@"-smp",[NSString stringWithFormat:@"%lu",(unsigned long)effectiveCPU],@"-m",memory,
        @"-object",[NSString stringWithFormat:appleSilicon?
            @"memory-backend-shm,id=pvg-ram,size=%@M,share=on":
            @"memory-backend-ram,id=pvg-ram,size=%@M",memory],
        @"-machine",@"memory-backend=pvg-ram",@"-nodefaults",@"-vga",@"none",
        @"-device",@"apple-gfx-pci",@"-display",@"none",
        // Darwin9's EHCI uses legacy IRQ10. Keep it off VGA's PIRQ F,
        // whose PIC alias is deliberately disabled after _PIC(1). Slot5
        // routes EHCI INTD to PIRQ E instead; newer guests retain their map.
        @"-device",[self.machine.guest isEqual:@"leopard"]?@"ich9-usb-ehci1,id=usb,bus=pcie.0,addr=0x5":@"ich9-usb-ehci1,id=usb",@"-device",[NSString stringWithFormat:@"usb-kbd,id=keyboard,bus=usb.0,port=1,apple-layout=%@",keyboardLayout],
        // USB passthrough bus (USB 2 and 3). A fixed slot after the network
        // adapter's leaves existing device addresses and services unchanged.
        @"-device",xhciDevice,
        @"-device",@"usb-tablet,id=tablet,bus=usb.0,port=2",
        // Apple's Intel guest agent opens this exact VirtIO console name.
        // Keep its control endpoint inside the per-session private directory;
        // unlike network forwarding it is never exposed on a TCP interface.
        @"-device",@"virtio-serial-pci,id=guestserial",
        @"-chardev",[NSString stringWithFormat:@"socket,id=guestagent,path=%@,server=on,wait=off",
            VIMOptionPath([self.runtimeDirectory stringByAppendingPathComponent:@"guest-agent"])],
        // Older systems have Apple16X50Serial but no AppleVirtIOConsole.
        // Keep metadata local and on the same app-owned QGA socket. Graphics
        // and bulk support-media delivery never travel over this slow UART.
        @"-device",self.machine.preMetalGuest?
            @"isa-serial,chardev=guestagent,index=1":
            @"virtserialport,bus=guestserial.0,chardev=guestagent,name=org.qemu.guest_agent.0",
        // A distinct channel, never another client of the guest-agent socket.
        // Present it even when sharing is off so enabling it needs no restart.
        @"-chardev",[NSString stringWithFormat:@"socket,id=clipboard,path=%@,server=on,wait=off",
            VIMOptionPath([self.runtimeDirectory stringByAppendingPathComponent:@"clipboard"])],
        @"-device",self.machine.preMetalGuest?@"isa-serial,chardev=clipboard,index=0":@"virtserialport,bus=guestserial.0,chardev=clipboard,name=org.vim.clipboard",
        // Old donated framebuffer drivers do not report DPMS to host PVG.
        // Dedicated metadata events remain available with clipboard disabled.
        @"-chardev",[NSString stringWithFormat:@"socket,id=displaypower,path=%@,server=on,wait=off",
            VIMOptionPath([self.runtimeDirectory stringByAppendingPathComponent:@"displaypower"])],
        @"-device",@"virtserialport,bus=guestserial.0,chardev=displaypower,name=org.vim.display"]];
    // A true relative mouse beside the absolute tablet, for classic games that
    // read the tablet's coordinates as huge deltas.
    if(self.machine.preMetalGuest)[baseArguments addObjectsFromArray:@[@"-device",@"ich9-usb-ehci2,id=usb2",
        @"-device",@"usb-mouse,id=relative-mouse,bus=usb2.0,port=2"]];
    if([@[@"mojave",@"catalina"] containsObject:self.machine.guest]) {
        // These Recovery images ship Apple16X50Serial but not Apple's QGA.
        // Installed macOS keeps its native VirtIO channel; only the Recovery
        // service opens COM2. No graphics or payload archive uses this UART.
        [baseArguments addObjectsFromArray:@[@"-chardev",[NSString stringWithFormat:
            @"socket,id=recoveryagent,path=%@,server=on,wait=off",
            VIMOptionPath([self.runtimeDirectory stringByAppendingPathComponent:@"recovery-agent"])],
            @"-device",@"isa-serial,chardev=recoveryagent,index=1"]];
    }
    // Native Tiger's 16X50 driver requires the dedicated ISA edge/high
    // contract, not upstream AML's shared level interrupt. Repeated native
    // boots and verified bulk/control traffic qualify this Tiger-only path.
    if([self.machine.guest isEqual:@"tiger"])
        [baseArguments addObjectsFromArray:@[@"-global",@"isa-serial.acpi-irq-edge=on"]];
    if(!efiOverride&&!self.machine.preMetalGuest)[baseArguments addObjectsFromArray:@[@"-fw_cfg",bootPolicy]];
    // Boot-time only; older per-OS firmware ignores this named item. The
    // unified image uses it before loading the unchanged OpenCore profile.
    [baseArguments addObjectsFromArray:@[@"-fw_cfg",[NSString stringWithFormat:
        @"name=opt/org.virtualintelmac/firmware-profile,string=%@",self.machine.guest]]];
    if(!installerDisplay) {
        // The existing QEMU property supplies the initial native display mode;
        // no fixed 1920-wide default or wait for the desktop/guest tool.
        NSDictionary *graphics=@{@"driver":@"apple-gfx-pci",@"display-modes":@[
            [NSString stringWithFormat:@"%lux%lu@60",(unsigned long)initialPixels.width,(unsigned long)initialPixels.height]]};
        NSData *json=[NSJSONSerialization dataWithJSONObject:graphics options:0 error:NULL];
        baseArguments[[baseArguments indexOfObject:@"apple-gfx-pci"]]=[[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding];
    }
    if([self.machine.guest isEqual:@"elcapitan"]) {
        // Actual15G31 recovery relocates the low halves of 64-bit PCI BARs
        // below4GB but leaves OVMF's high dwords in the device. Its page table
        // maps XHCI at0x88004000 while the device decodes0x888004000; the first
        // capability read returns all ones and Apple's unplug path panics.
        // OVMF's native zero-aperture policy allocates the complete BAR below
        //4GB up front. Keep USB3 and native drivers, not an Apple kext patch.
        [baseArguments addObjectsFromArray:@[@"-fw_cfg",@"name=opt/ovmf/X-PciMmio64Mb,string=0"]];
    }
    // Do not let a pending host microphone permission prevent even QMP from
    // starting. The existing Microphone settings action can grant access for
    // a subsequent boot; retain the user's saved routing and enable playback.
    if(!config[@"AudioEnabled"]||[config[@"AudioEnabled"] boolValue]) {
        NSMutableString *audio=[NSMutableString stringWithString:@"sdl,id=audio0"];
        // QEMU otherwise fixes its mixer at 44.1 kHz even on a 48 kHz host.
        // Match the selected output's current rate: avoid a second converter
        // after guest mixing, without changing the host device or queue size.
        [audio appendFormat:@",out.frequency=%lu",(unsigned long)VIMHostOutputSampleRate(VIMAudioSelection(config,NO))];
        // Capture also follows its selected physical device, independently of
        // output. Avoid SDL's native-input -> 44.1 kHz -> guest-rate chain.
        [audio appendFormat:@",in.frequency=%lu",(unsigned long)VIMHostInputSampleRate(audioInput)];
        if([audioInput isEqual:@"disabled"])[audio appendString:@",in.voices=0"];
        if([VIMAudioSelection(config,NO) isEqual:@"disabled"])[audio appendString:@",out.voices=0"];
        [baseArguments addObjectsFromArray:@[@"-audiodev",audio]];
        // Keep this in the original PCI-device order so existing network
        // service associations are not disturbed by the sound implementation.
        // Big Sur and later ship AppleVirtIOSound (IOVirtIOPrimaryMatch 0x00191af4).
        if(VIMIsAssistantGuest(self.machine.guest))
            [baseArguments addObjectsFromArray:@[@"-device",@"virtio-sound-pci,audiodev=audio0,x-apple-reconfigure=on"]];
        else [baseArguments addObjectsFromArray:@[@"-device",@"intel-hda,id=hda",@"-device",@"hda-duplex,bus=hda.0,audiodev=audio0"]];
        // Explicit development-only cold-codec trace through the normal app
        // launch. No QEMU debugger or additional control connection is needed.
        if(!VIMIsAssistantGuest(self.machine.guest)&&[NSProcessInfo.processInfo.arguments containsObject:@"--trace-hda-codec"])
            [baseArguments addObjectsFromArray:@[@"-global",@"intel-hda.debug=2",@"-global",@"hda-duplex.debug=2"]];
    }
    if(!efiOverride&&[@[@"snowleopard",@"lion",@"mountainlion",@"mavericks",@"yosemite",
                        @"elcapitan",@"sierra",@"highsierra"] containsObject:self.machine.guest]) {
        // The bundled MacPro5,1 profiles preserve the virtual DIMM records.
        // Report a period-appropriate nominal speed in SMBIOS, not a host
        // bandwidth claim. Capacity, memory timing and the TSC are unchanged.
        [baseArguments addObjectsFromArray:@[@"-smbios",@"type=17,speed=1066"]];
    }
    if(!efiOverride&&self.machine.preMetalGuest) {
        // Older bundled profiles leave the serial empty. Supply a clearly
        // virtual, stable identifier without borrowing the host's identity
        // or changing the firmware profile, hardware UUID, or board ID.
        NSUUID *identifier=[[NSUUID alloc] initWithUUIDString:config[@"Identifier"]];
        if(identifier) {
            NSString *uuid=identifier.UUIDString;
            NSString *serial=[uuid substringFromIndex:uuid.length-12];
            [baseArguments addObjectsFromArray:@[@"-smbios",[NSString stringWithFormat:@"type=1,serial=%@",serial]]];
        }
    }
    [baseArguments addObjectsFromArray:@[
        @"-device",@"isa-applesmc,osk=ourhardworkbythesewordsguardedpleasedontsteal(c)AppleComputerInc",@"-smbios",@"type=2",
        @"-drive",[NSString stringWithFormat:@"if=pflash,format=raw,readonly=on,file=%@",path(@"Firmware")],
        @"-drive",[NSString stringWithFormat:@"if=pflash,format=raw,file=%@",path(@"NVRAM")],
        @"-drive",[NSString stringWithFormat:@"id=opencore,if=none,format=raw,%@,file=%@",
            @"snapshot=on",path(@"BootMedia")],
        // OVMF has NvmExpressDxe, while native Tiger has no NVMe block driver.
        // Keep the bootloader disk available to firmware, not Disk Arbitration:
        // an ESP-only IDE disk otherwise races Tiger's unreadable-media dialog
        // before its guest agent can register a per-disk no-mount policy.
        // The installed OS disk stays on the same native IDE controller.
        @"-device",[self.machine.guest isEqual:@"tiger"]?
            @"nvme,bus=pcie.0,addr=0x8,drive=opencore,bootindex=1,serial=VIMFirmwareEFI":
            @"ide-hd,bus=ide.0,drive=opencore,bootindex=1,rotation_rate=1",
        @"-drive",[NSString stringWithFormat:@"id=macos,if=none,format=qcow2,file=%@",path(@"Disk")],
        @"-device",systemDiskDevice,
        // On q35 the auto-assigned slot 5 shares INTx with EHCI (IRQ 21).
        // Apple's 8254X filter can consume the masked initial LSC while
        // servicing that unrelated USB interrupt, leaving en0 inactive.
        // Reserve slot 6 / IRQ 22: no emulated-register or guest-driver patch,
        // link reset, or delayed boot-time reconnect is necessary.
        // Ventura removed AppleIntel8254XEthernet; macOS 13 and later drive
        // VirtIO networking instead. Same slot, id (link control) and MAC.
        @"-device",[NSString stringWithFormat:@"%@,id=ethernet,bus=pcie.0,addr=0x6,netdev=net0,mac=%@",
            VIMNetworkDeviceModel(self.machine.guest,config),mac],
        @"-qmp",[NSString stringWithFormat:@"unix:%@,server=on,wait=off",qmp],
        @"-chardev",[NSString stringWithFormat:@"socket,id=debugqmp,path=%@,server=on,wait=off",VIMOptionPath(debugQMP)],
        @"-mon",@"chardev=debugqmp,mode=control",
        @"-serial",self.machine.preMetalGuest?@"none":[NSString stringWithFormat:@"file:%@",[self.machine.URL.path stringByAppendingPathComponent:@"State/serial.log"]],
        @"-monitor",@"none",@"-action",@"reboot=shutdown"]];
    self.debugQGAPath=[self.runtimeDirectory stringByAppendingPathComponent:@"guest-agent"];
    [baseArguments addObjectsFromArray:@[@"-netdev",network]];
    // Establish an unplugged cable before executing any guest instruction.
    // Keep the backend available so reconnecting never needs a guest reboot.
    if(openGLInprocess || (config[@"NetworkConnected"]&&![config[@"NetworkConnected"] boolValue]))VIMEnsureStartPausedFlag(baseArguments,&hasStartPausedFlag);
    NSMutableArray *mediaArguments=baseArguments;
    // Explicit development diagnosis only: capture boot-time PHY accesses
    // through QEMU's disabled-by-default tracing, not a second QMP client.
    if([NSProcessInfo.processInfo.arguments containsObject:@"--trace-network"])
        [mediaArguments addObjectsFromArray:@[@"-trace",@"enable=e1000_*",@"-trace",@"enable=e1000x_link_negotiation_*"]];
    if([NSProcessInfo.processInfo.arguments containsObject:@"--trace-cursor"])
        [mediaArguments addObjectsFromArray:@[@"-trace",@"enable=vmware_cursor_define"]];
    // Explicit development diagnosis of AHCI stalls: command issue/completion
    // and interrupt delivery only, written to its own file, not session.log.
    if([NSProcessInfo.processInfo.arguments containsObject:@"--trace-storage"]) {
        for(NSString *event in @[@"process_ncq_command",@"ncq_finish",@"execute_ncq_command_*",@"ahci_cmd_done",
                                 @"ahci_start_dma",@"ahci_trigger_irq",@"ahci_check_irq",@"ahci_irq_*",
                                 @"ahci_reset",@"ahci_reset_port",@"handle_cmd_busy",@"ahci_dma_prepare_buf_fail",
                                 @"ahci_populate_sglist_*",@"handle_cmd_bad*"])
            [mediaArguments addObjectsFromArray:@[@"-trace",[@"enable=" stringByAppendingString:event]]];
        [mediaArguments addObjectsFromArray:@[@"-D",[self.machine.URL.path stringByAppendingPathComponent:@"State/storage-trace.log"]]];
    }
    if([NSProcessInfo.processInfo.arguments containsObject:@"--trace-image-enumeration"])
        [mediaArguments addObjectsFromArray:@[@"-trace",@"enable=usb_msd_maxlun"]];
    if([NSProcessInfo.processInfo.arguments containsObject:@"--firmware-diagnostics"])
        [mediaArguments addObjectsFromArray:@[@"-debugcon",[@"file:" stringByAppendingString:[self.machine.URL.path stringByAppendingPathComponent:@"State/firmware.log"]],@"-global",@"isa-debugcon.iobase=0x402"]];
    // Explicit, short boot diagnosis only; no logging cost in normal runs.
    // Captures early traps/triple faults before the guest can write a panic.
    // Stop on the first reset and retain a separate file for this process.
    if([NSProcessInfo.processInfo.arguments containsObject:@"--trace-boot-exceptions"])
        [mediaArguments addObjectsFromArray:@[@"-d",@"int,cpu_reset,guest_errors",@"-D",
            [self.machine.URL.path stringByAppendingPathComponent:@"State/boot-exceptions-%d.log"]]];
    // Kernel debugging for the opt-in legacy harness, bound to loopback only.
    // Does not open a second QMP owner or expose debug access in normal VMs.
    NSInteger openGLGDB=[config[@"LegacyGDBPort"] integerValue];
    if(self.machine.openGLResearchGuest&&openGLGDB>0&&openGLGDB<=65535)
        [mediaArguments addObjectsFromArray:@[@"-gdb",[NSString stringWithFormat:@"tcp:127.0.0.1:%ld",(long)openGLGDB]]];
    // Independent read-only support media: never take over the user's CD/DVD
    // or the macOS installer. Insert only during setup and eject after copying.
    [mediaArguments addObjectsFromArray:@[@"-drive",@"id=setup-support,if=none,media=cdrom,readonly=on",@"-device",@"ide-cd,id=setup-support-device,bus=ide.4,drive=setup-support"]];
    NSString *optical=config[@"OpticalMedia"];
    NSError *opticalFailure=nil;
    NSString *opticalFormat=optical.length?VIMOpticalImageFormat(optical,&opticalFailure):nil;
    if(optical.length&&!opticalFormat) {
        // Removable media can disappear when a library moves to another Mac.
        // Boot with an empty drive and forget the unavailable optional image
        // below. This never applies to the system disk or required installer.
        if([opticalFailure.domain isEqual:NSPOSIXErrorDomain]&&(opticalFailure.code==ENOENT||opticalFailure.code==ENOTDIR)) {
            unavailableImages[@0]=optical;optical=nil;
        } else {
            if(error)*error=VIMFriendlyDiscImageError(optical,opticalFailure);
            [self cleanUp];return NO;
        }
    }
    BOOL diskImage=[opticalFormat isEqual:@"dmg"];
    NSString *opticalDrive=optical.length&&!diskImage?[NSString stringWithFormat:@"id=cdrom,if=none,media=cdrom,format=raw,readonly=on,file=%@",VIMOptionPath(optical)]:@"id=cdrom,if=none,media=cdrom,readonly=on";
    [mediaArguments addObjectsFromArray:@[@"-drive",opticalDrive,@"-device",@"ide-cd,id=cdrom-device,bus=ide.3,drive=cdrom"]];
    // DMGs are disks, not optical sectors: preserve their 512-byte geometry
    // through a stock USB/SCSI removable device. Both backends are read-only;
    // the unused drive has no medium, not a converted or cached placeholder.
    NSString *imageDrive=diskImage?[NSString stringWithFormat:@"id=removable-image,if=none,media=disk,format=dmg,readonly=on,file=%@",VIMOptionPath(optical)]:@"id=removable-image,if=none,media=disk,readonly=on";
    [mediaArguments addObjectsFromArray:@[@"-drive",imageDrive,@"-device",[NSString stringWithFormat:@"usb-bot,id=image-usb,bus=%@,port=%lu",VIMImageUSBBus(self.machine.guest),(unsigned long)VIMImageUSBPort(self.machine.guest,0)],@"-device",@"scsi-hd,id=image-device,bus=image-usb.0,drive=removable-image,removable=on,logical_block_size=512,physical_block_size=512"]];
    self.insertedMediaPath=optical?:@"";self.insertedMediaFormat=opticalFormat;
    {uint64_t dev=0,ino=0;VIMFileIdentity(optical,&dev,&ino);self.insertedMediaDev=dev;self.insertedMediaInode=ino;}
    self.additionalMedia=[NSMutableDictionary new];
    self.imageDevices=[NSMutableSet new];
    for(NSUInteger slot=1;slot<VIMImageSlotCount;slot++) {
        NSString *path=VIMImageSlotPath(config,slot);NSError *failure=nil;
        NSString *format=path.length?VIMOpticalImageFormat(path,&failure):nil;
        if(failure) {
            if([failure.domain isEqual:NSPOSIXErrorDomain]&&(failure.code==ENOENT||failure.code==ENOTDIR)) {
                unavailableImages[@(slot)]=path;path=@"";
            }
            else {if(error)*error=VIMFriendlyDiscImageError(path,failure);[self cleanUp];return NO;}
        }
        if(path.length)self.additionalMedia[@(slot)]=@{@"Path":path,@"Format":format};
        NSString *backend=[NSString stringWithFormat:@"image-backend-%lu",(unsigned long)slot];
        NSString *drive=[NSString stringWithFormat:@"id=%@,if=none,media=disk,readonly=on%@",backend,
            path.length?[NSString stringWithFormat:@",format=%@,file=%@",format,VIMOptionPath(path)]:@""];
        if(path.length) {
            [mediaArguments addObjectsFromArray:@[@"-drive",drive]];
            NSString *transport=[NSString stringWithFormat:@"image-usb-%lu",(unsigned long)slot];
            NSString *device=[NSString stringWithFormat:@"scsi-hd,id=%@,bus=%@.0,drive=%@,removable=on,logical_block_size=512,physical_block_size=512",
                VIMImageSlotDevice(slot,format),transport,backend];
            [mediaArguments addObjectsFromArray:@[@"-device",[NSString stringWithFormat:@"usb-bot,id=%@,bus=%@,port=%lu",transport,VIMImageUSBBus(self.machine.guest),(unsigned long)VIMImageUSBPort(self.machine.guest,slot)],@"-device",device]];
            [self.imageDevices addObject:@(slot)];
        }
    }
    if(self.machine.preMetalGuest&&config[@"InstallerMedia"]) {
        NSError *setupError=nil;NSURL *policy=[VIMAutomaticSetup configurationMediaForMachine:self.machine error:&setupError];
        if(setupError){if(error)*error=setupError;[self cleanUp];return NO;}
        self.openGLSetupMediaAttached=policy!=nil;
        if(policy)[mediaArguments addObjectsFromArray:@[@"-drive",[NSString stringWithFormat:@"id=opengl-setup,if=none,media=cdrom,format=raw,readonly=on,file=%@",VIMOptionPath(policy.path)],
            @"-device",@"ide-cd,id=opengl-setup-device,bus=ide.5,drive=opengl-setup"]];
    }
    self.task.arguments=mediaArguments;
    if(installerDisplay || config[@"InstallerMedia"]) {
        NSMutableArray *arguments=[self.task.arguments mutableCopy];
        if(installerDisplay) {
            NSUInteger vga=[arguments indexOfObject:@"-vga"];
            arguments[vga+1]=openGLSVGA?@"vmware":@"std";
            if(openGLDirectDisplay) {
                [arguments addObjectsFromArray:@[@"-global",@"vmware-svga.passthrough-opengl-bridge=on",
                    @"-global",@"vmware-svga.vgamem_mb=512",
                    // This research layout's SVGA/EHCI use native GSI21.
                    // Remove only their duplicate PIC fanout after _PIC(1),
                    // preserving SATA's real legacy route and boot PIC mode.
                    @"-global",@"ICH9-LPC.x-apic-pirq-f-native-only=on"]];
                // This installed research guest uses the installer display
                // transport, not installer display semantics. A real panel
                // contract lets Mavericks choose HiDPI without a preference.
                NSString *mode=self.displayMode;
                BOOL explicitMode=config[@"DisplayMode"]!=nil||config[@"RetinaEnabled"]!=nil;
                BOOL retina=[mode isEqual:@"retina"]&&(explicitMode||self.window.backingScaleFactor>1);
                // Panel capability is hardware, not the current UI choice.
                // Booting Scaled must not turn a Retina host into a low-DPI
                // physical panel: 10.8 then omits every native 2x mode and
                // cannot switch back to Retina without another boot. Keep
                // both choices available; guest-display selects the requested
                // 1x/2x mode through the existing production path afterward.
                BOOL retinaPanel=self.supportsRetinaDisplay&&(retina||self.window.backingScaleFactor>1);
                [arguments addObjectsFromArray:@[@"-global",[NSString stringWithFormat:@"vmware-svga.passthrough-opengl-panel-width=%u",retinaPanel?2560:1280],
                    @"-global",[NSString stringWithFormat:@"vmware-svga.passthrough-opengl-panel-height=%u",retinaPanel?1600:800],
                    @"-global",[NSString stringWithFormat:@"vmware-svga.passthrough-opengl-ui-scale=%u",retinaPanel?2:1]]];
            }
            if(!openGLSVGA)
                [arguments addObjectsFromArray:@[@"-global",@"VGA.xres=1280",@"-global",@"VGA.yres=800"]];
            NSUInteger pvg=[arguments indexOfObject:@"apple-gfx-pci"];
            [arguments removeObjectsInRange:NSMakeRange(pvg-1,2)];
        }
        // After startosinstall staged the install, attached installer media
        // gives OpenCore a Recovery entry to fall back to, and it sometimes
        // does, despite efi-boot-device selecting the staged installer.
        // Leave the media off those boots; Recovery is no longer needed.
        NSDictionary *nativeSetup=[NSDictionary dictionaryWithContentsOfURL:[self.machine.URL URLByAppendingPathComponent:@"State/NativeSetup.plist"]];
        BOOL stagedInstall=!self.machine.preMetalGuest&&[nativeSetup[@"InstallDispatched"] isEqual:@YES]&&
            VIMFirmwareHasStagedInstallAtURL([self.machine.URL URLByAppendingPathComponent:config[@"NVRAM"]]);
        if(stagedInstall)[self.log writeData:[@"\n[ChimeraVM] Staged macOS install: installer media left off this boot.\n" dataUsingEncoding:NSUTF8StringEncoding]];
        if(config[@"InstallerMedia"]&&!stagedInstall) [arguments addObjectsFromArray:@[@"-drive",[NSString stringWithFormat:@"id=installer,if=none,format=raw,%@,file=%@",
            [config[@"InstallerMediaKind"] isEqual:@"disk"]?@"snapshot=on":@"readonly=on",path(@"InstallerMedia")],
            @"-device",[config[@"InstallerMediaKind"] isEqual:@"disk"]?
                @"ide-hd,bus=ide.2,unit=0,drive=installer,bootindex=3,rotation_rate=1":
                @"ide-cd,bus=ide.2,unit=0,drive=installer,bootindex=3"]];
        self.task.arguments=arguments;
    }
    }
    NSMutableDictionary *environment=[NSProcessInfo.processInfo.environment mutableCopy];
    BOOL isVMwareSVGA=[self.launchedWindowsGPU isEqual:@"vmware-svga"]||[self.launchedWindowsGPU isEqual:@"svga"];
    // The VM preference, not a leftover research-shell variable, owns the
    // backend. Keep optional experimental modes and diagnostic polling off.
    // Diagnostic launches (--guest-diagnostics) keep the tally and tight/cache A/B switches.
    BOOL allowDiag=[NSProcessInfo.processInfo.arguments containsObject:@"--guest-diagnostics"];
    NSSet *diagnosticKeys=[NSSet setWithArray:@[@"LC_HVDBT_TALLY",@"LC_HVDBT_TIGHT",@"LC_HVDBT_CC_MB"]];
    for(NSString *key in environment.allKeys)
        if(([key hasPrefix:@"LC_HVDBT"]&&![key isEqual:@"LC_HVDBT_VM3D_VSYNC_FIX"]&&
            ![key isEqual:@"LC_HVDBT_NO_TCG"]&&![key isEqual:@"LC_HVDBT_NO_TCG_LOG"]&&
            !(isVMwareSVGA&&[key isEqual:@"LC_HVDBT_VM3D_HWVSYNC"])&&
            !(allowDiag&&[diagnosticKeys containsObject:key]))||[key hasPrefix:@"ENGINE_"]||
           [key isEqual:@"VIM_HYBRID_WATCHDOG"]||[key isEqual:@"VAG_X87_MODE"])[environment removeObjectForKey:key];
    BOOL referenceTCG=NO;
    if(!VIMApplyAudioDeviceEnvironment(environment,config,audioInput,error)){[self cleanUp];return NO;}
    if(windowsGuest) {
        [environment addEntriesFromDictionary:VIMWindowsHybridEnvironment()];
        environment[@"VIM_Q35_IA32"]=[VIMWindowsFirmwareMode(config,self.machine.guest) isEqual:@"uefi32"]?@"1":@"0";
        environment[@"LC_HVDBT"]=appleSilicon&&!emulation?@"1":@"0";
        if(appleSilicon&&!emulation)
            environment[@"VAG_X87_MODE"]=VIMX87Mode(cpuConfiguration);
        else
            [environment removeObjectForKey:@"VAG_X87_MODE"];
        environment[@"LC_HVDBT_DSE_COMPAT"]=VIMDriverSignatureCompatEnvValue(self.launchedDriverSignatureCompat?:@"whitelist");
        if (!environment[@"LC_HVDBT_NO_TCG"] && [config[@"HVDBTNoTCG"] isKindOfClass:NSString.class] && [config[@"HVDBTNoTCG"] length])
            environment[@"LC_HVDBT_NO_TCG"] = config[@"HVDBTNoTCG"];
        if (!environment[@"LC_HVDBT_NO_TCG_LOG"] && [config[@"HVDBTNoTCGLog"] isKindOfClass:NSString.class] && [config[@"HVDBTNoTCGLog"] length])
            environment[@"LC_HVDBT_NO_TCG_LOG"] = config[@"HVDBTNoTCGLog"];
        if ([self.machine.guest isEqual:@"winxp"])
            environment[@"LC_HVDBT_XP_SMP"] = @"1";
        environment[@"LC_HVDBT_AOT_CACHE"]=[self.machine.URL.path stringByAppendingPathComponent:
            [NSString stringWithFormat:@"State/%@-hvdbt.aot",self.machine.guest]];
        NSArray *resolvedPrio=[VIMPerformanceMonitorController resolvedPriorityExecutablesForConfiguration:self.machine.configuration];
        NSString *prioExes=[VIMPerformanceMonitorController environmentStringForPriorityExecutables:resolvedPrio];
        self.launchedPriorityExecutables=prioExes;
        if(prioExes.length) {
            environment[@"LC_HVDBT_PRIORITY_EXES"]=prioExes;
            NSString *diskCfg=[config[@"Disk"] isKindOfClass:NSString.class]?config[@"Disk"]:@"";
            NSString *diskPath=diskCfg.length?
                (([config[@"DiskExternal"] isEqual:@YES]&&diskCfg.isAbsolutePath)?diskCfg:[self.machine.URL.path stringByAppendingPathComponent:diskCfg]):@"";
            if(diskPath.length&&[NSFileManager.defaultManager fileExistsAtPath:diskPath]) {
                NSString *stateDir=[self.machine.URL.path stringByAppendingPathComponent:@"State"];
                [NSFileManager.defaultManager createDirectoryAtPath:stateDir withIntermediateDirectories:YES attributes:nil error:nil];
                NSString *prioBinPath=[stateDir stringByAppendingPathComponent:
                    [NSString stringWithFormat:@"%@-priority-pages.bin",self.machine.guest?:@"vm"]];
                NSMutableArray<NSString *> *names=[NSMutableArray array];
                uint8_t tiers[128];
                size_t exeCnt=0;
                NSMutableSet<NSString *> *seen=[NSMutableSet set];
                for(id item in resolvedPrio) {
                    if(exeCnt>=128||![item isKindOfClass:NSDictionary.class])continue;
                    NSDictionary *d=(NSDictionary *)item;
                    BOOL enabled=d[@"Enabled"]?[d[@"Enabled"] boolValue]:YES;
                    if(!enabled)continue;
                    NSString *nm=[d[@"Name"] isKindOfClass:NSString.class]?d[@"Name"]:@"";
                    if(!nm.length)continue;
                    NSString *low=nm.lowercaseString;
                    if([seen containsObject:low])continue;
                    [seen addObject:low];
                    [names addObject:nm];
                    BOOL isHigh=[d[@"Level"] isKindOfClass:NSString.class]&&[d[@"Level"] isEqualToString:@"high"];
                    tiers[exeCnt++]=isHigh?1:2;
                }
                if(exeCnt>0) {
                    const char *cNames[128];
                    for(size_t i=0;i<exeCnt;i++)cNames[i]=names[i].UTF8String;
                    size_t matchedExes=0, hashedPages=0;
                    CFAbsoluteTime t0=CFAbsoluteTimeGetCurrent();
                    int rc=VIMGuestDiskExtractPriorityPageHashes(diskPath.fileSystemRepresentation,
                                                                 cNames, tiers, exeCnt,
                                                                 prioBinPath.fileSystemRepresentation,
                                                                 &matchedExes, &hashedPages);
                    double ms=(CFAbsoluteTimeGetCurrent()-t0)*1000.0;
                    if(rc==0&&hashedPages>0) {
                        environment[@"LC_HVDBT_PRIORITY_PAGES"]=prioBinPath;
                        prioPagesLog=[NSString stringWithFormat:@"Priority PE pages: matched_exes=%zu hashed_pages=%zu (%.1f ms) -> %@",
                            matchedExes, hashedPages, ms, prioBinPath.lastPathComponent];
                    } else if(rc==0) {
                        prioPagesLog=[NSString stringWithFormat:@"Priority PE pages: matched_exes=%zu hashed_pages=0 (%.1f ms)",
                            matchedExes, ms];
                    } else {
                        prioPagesLog=[NSString stringWithFormat:@"Priority PE pages: scan skipped/failed (rc=%d, %.1f ms)", rc, ms];
                    }
                }
            }
        }
        for(NSString *key in environment.allKeys)
            if([key hasPrefix:@"PVG_"])[environment removeObjectForKey:key];
        [environment removeObjectForKey:@"DYLD_INSERT_LIBRARIES"];
        [environment removeObjectForKey:@"VMVGA_ZERO_COPY"];
        environment[@"VIM_INPUT_BACKPRESSURE"]=@"1";
        environment[@"VIM_INSTALLER_DISPLAY_SOCKET"]=self.displayConnection.socketPath;
        environment[@"VIM_DISPLAY_EVENT_DRIVEN"]=@"1";
        environment[@"VIM_SURFACE_SERVICE"]=windowsSurfaceService;
        environment[@"VIM_VMPORT_SOCKET"]=self.vmwareTools.socketPath;
        environment[@"QEMU_COREAUDIO_SILENCE_SUSPEND"]=@"1";
        uint32_t refreshMHz=self.lastRequestedRefreshMHz?:VIMConfiguredRefreshRateMHz(self.machine.editableConfiguration,self.window.screen?:NSScreen.mainScreen);
        uint64_t refreshNs=1000000000000ULL/MAX(24000u,refreshMHz);
        environment[@"VIM_DISPLAY_REFRESH_NS"]=[NSString stringWithFormat:@"%llu",(unsigned long long)refreshNs];
        environment[@"VIM_DISPLAY_INITIAL_REFRESH_MHZ"]=[NSString stringWithFormat:@"%u",refreshMHz];
        NSFileManager *fm=NSFileManager.defaultManager;
        if([self.launchedWindowsGPU isEqual:@"virtio-gpu"]&&resolvedVirtIOBase.length) {
            // Isolate Venus/KosmicKrisp strictly from any inherited MoltenVK/DXVK/SVGA env.
            for(NSString *moltenKey in @[@"VK_DRIVER_FILES",@"VK_ICD_FILENAMES",@"DYLD_LIBRARY_PATH",@"AERO_RUNTIME_DIR",@"VMVGA_LIBDIR",@"LC_HVDBT_VM3D_HWVSYNC"])
                [environment removeObjectForKey:moltenKey];
            for(NSString *envKey in environment.allKeys)
                if([envKey hasPrefix:@"VMVGA_"])[environment removeObjectForKey:envKey];
            environment[@"VIM_DISPLAY_GL"]=@"1";
            environment[@"VIM_DISPLAY_SURFACE_ENDPOINT"]=[self.runtimeDirectory stringByAppendingPathComponent:@"display-surface-endpoint.plist"];
            environment[@"ANGLE_DEFAULT_PLATFORM"]=@"metal";
            environment[@"DYLD_FALLBACK_LIBRARY_PATH"]=resolvedVirtIOLibPath;
            environment[@"RENDER_SERVER_EXEC_PATH"]=resolvedVirtIORenderServer;
            // Keep KosmicKrisp strictly isolated for Venus; never point Venus at MoltenVK.
            if(virtioVenusActive&&resolvedVenusVulkanLib.length) {
                environment[@"VKR_VULKAN_LIBRARY"]=resolvedVenusVulkanLib;
            } else {
                [environment removeObjectForKey:@"VKR_VULKAN_LIBRARY"];
            }
            NSString *dxBackend=self.launchedVirtIOGPUBackend?:@"auto";
            BOOL wantD3DMetal=([dxBackend isEqual:@"d3dmetal"]||[dxBackend isEqual:@"auto"]);
            BOOL d3dMetalActive=NO;
            if(wantD3DMetal) {
                NSString *resolvedFW=[VIMD3DMetalManager resolvedFrameworkPathForEnvironment:environment];
                VIMD3DMetalValidationResult *d3dVal=[VIMD3DMetalManager validateFrameworkAtPath:resolvedFW];
                NSString *selfTestFailure=d3dVal.valid?[VIMD3DMetalManager lastSelfTestFailureForFrameworkAtPath:d3dVal.frameworkPath]:nil;
                BOOL hasBridge=NO;
                for(NSString *dir in [resolvedVirtIOLibPath componentsSeparatedByString:@":"]) {
                    if(dir.length&&[fm isReadableFileAtPath:[dir stringByAppendingPathComponent:@"libd3dmetal-native.dylib"]]) {
                        hasBridge=YES;break;
                    }
                }
                if(!hasBridge) {
                    NSString *bundledBridge=[VIMD3DMetalManager bundledD3DMetalNativeLibraryPath];
                    if(bundledBridge.length&&[fm isReadableFileAtPath:bundledBridge]) {
                        NSString *bridgeDir=bundledBridge.stringByDeletingLastPathComponent;
                        if(bridgeDir.length) {
                            NSString *curFallback=environment[@"DYLD_FALLBACK_LIBRARY_PATH"];
                            environment[@"DYLD_FALLBACK_LIBRARY_PATH"]=curFallback.length
                                ?[NSString stringWithFormat:@"%@:%@",curFallback,bridgeDir]
                                :bridgeDir;
                        }
                        hasBridge=YES;
                    }
                }
                if(d3dVal.valid&&!selfTestFailure.length&&hasBridge) {
                    d3dMetalActive=YES;
                    self.launchedVirtIOGPUBackend=@"d3dmetal";
                    environment[@"NPT_BACKEND"]=@"d3dmetal";
                    environment[@"NEPTUNE_DX_BACKEND"]=@"d3dmetal";
                    environment[@"VAG_DIRECTX_BACKEND"]=@"d3dmetal";
                    environment[@"VIM_NEPTUNE_BACKEND"]=@"d3dmetal";
                    environment[@"D3DMETAL_FRAMEWORK_PATH"]=d3dVal.frameworkPath;
                    neptuneLaunchLog=[NSString stringWithFormat:@"Neptune backend: d3dmetal (%@, %@)",
                        d3dVal.displayVersion,d3dVal.frameworkPath];
                } else {
                    NSString *fallbackReason=!d3dVal.valid
                        ?(d3dVal.failureReason?:@"D3DMetal.framework not configured or incompatible")
                        :(selfTestFailure.length
                            ?[NSString stringWithFormat:@"D3DMetal self-test failed (%@)",selfTestFailure]
                            :@"libd3dmetal-native.dylib bridge library not found");
                    neptuneLaunchLog=[NSString stringWithFormat:@"Neptune backend %@ falling back to dxmt: %@",
                        dxBackend,fallbackReason];
                }
            }
            if(!d3dMetalActive) {
                self.launchedVirtIOGPUBackend=@"dxmt";
                environment[@"NPT_BACKEND"]=@"dxmt";
                environment[@"NEPTUNE_DX_BACKEND"]=@"dxmt";
                environment[@"VAG_DIRECTX_BACKEND"]=@"dxmt";
                environment[@"VIM_NEPTUNE_BACKEND"]=@"dxmt";
                [environment removeObjectForKey:@"D3DMETAL_FRAMEWORK_PATH"];
                [environment removeObjectForKey:@"VAG_D3DMETAL_FRAMEWORK_PATH"];
            }
            if([environment[@"NPT_BACKEND"] isEqual:@"dxmt"]&&![environment[@"DXMT_SHADER_CACHE_PATH"] length]) {
                NSString *cacheDir=[self.machine.URL.path stringByAppendingPathComponent:@"State/dxmt-shader-cache"];
                [fm createDirectoryAtPath:cacheDir withIntermediateDirectories:YES attributes:nil error:nil];
                environment[@"DXMT_SHADER_CACHE_PATH"]=cacheDir;
            }
            if(!environment[@"VIRGL_LOG_LEVEL"])environment[@"VIRGL_LOG_LEVEL"]=@"info";
            self.launchedNeptuneBackend=self.launchedVirtIOGPUBackend;
        } else if(isVMwareSVGA) {
            [environment removeObjectForKey:@"VIM_DISPLAY_GL"];
            [environment removeObjectForKey:@"VKR_VULKAN_LIBRARY"];
            NSString *aeroRT=NSProcessInfo.processInfo.environment[@"AERO_RUNTIME_DIR"];
            NSArray *rtCandidates=@[
                aeroRT?:@"",
                [NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:@"Runtime/aero-runtime"],
                [NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:@"Runtime"],
                [NSHomeDirectory() stringByAppendingPathComponent:@".gemini/antigravity/scratch/aero-runtime"]];
            NSString *resolvedAero=nil;
            for(NSString *cand in rtCandidates) {
                if(cand.length&&[fm fileExistsAtPath:[cand stringByAppendingPathComponent:@"lib/libMoltenVK.dylib"]]) {
                    resolvedAero=cand;break;
                }
            }
            if(resolvedAero) {
                NSString *libDir=[resolvedAero stringByAppendingPathComponent:@"lib"];
                NSString *icdPath=[resolvedAero stringByAppendingPathComponent:@"share/vulkan/icd.d/MoltenVK_icd.json"];
                NSString *existingDyld=environment[@"DYLD_LIBRARY_PATH"];
                NSString *dxvkLogDir=[self.machine.URL.path stringByAppendingPathComponent:@"State/dxvk-logs"];
                [fm createDirectoryAtPath:dxvkLogDir withIntermediateDirectories:YES attributes:nil error:nil];
                environment[@"AERO_RUNTIME_DIR"]=resolvedAero;
                environment[@"VMVGA_LIBDIR"]=libDir;
                environment[@"DYLD_LIBRARY_PATH"]=existingDyld.length?[NSString stringWithFormat:@"%@:%@",libDir,existingDyld]:libDir;
                environment[@"VK_DRIVER_FILES"]=icdPath;
                environment[@"VK_ICD_FILENAMES"]=icdPath;
                environment[@"DXVK_LOG_PATH"]=dxvkLogDir;
                if(!environment[@"DXVK_LOG_LEVEL"])environment[@"DXVK_LOG_LEVEL"]=@"warn";
                environment[@"DXVK_PIPELINE_CACHE_FILE"]=[self.machine.URL.path stringByAppendingPathComponent:
                    [NSString stringWithFormat:@"State/%@-pipelines.cache",self.machine.guest]];
                environment[@"DXVK_CHUNK_FREE_GRACE"]=@"1";
                environment[@"DXVK_MVK_COMPLETION_FENCE"]=@"1";
                if(!environment[@"DXVK_MVK_STATIC_VERTEX_STRIDES"])environment[@"DXVK_MVK_STATIC_VERTEX_STRIDES"]=@"0";
                environment[@"DXVK_FORCE_DEPTH_LOAD"]=@"1";
                environment[@"DXVK_FORCE_COLOR_LOAD"]=@"1";
                environment[@"DXVK_NO_COLOR_STORE_DISCARD"]=@"1";
                environment[@"DXVK_ASYNC_PIPELINES"]=@"1";
                if(!environment[@"DXVK_ASYNC_WAIT_MS"])
                    environment[@"DXVK_ASYNC_WAIT_MS"]=VIMIsUEFIWindowsGuest(self.machine.guest)?@"150":@"500";
                if(!environment[@"DXVK_CONFIG"])environment[@"DXVK_CONFIG"]=@"dxvk.numCompilerThreads = 3";
            }
            environment[@"VMVGA_SHADER_CACHE"]=@"1";
            environment[@"VMVGA_ARTIFACT_FULL_REPLAY"]=@"1";
            environment[@"VMVGA_REPLAY_NORESET"]=@"1";
            environment[@"VMVGA_DMA_PARTIAL_UPLOAD"]=@"1";
            environment[@"VMVGA_X8_AS_A8"]=@"1";
            environment[@"VMVGA_PRESERVE_ON_RECREATE"]=@"1";
            environment[@"VMVGA_CLEAR_PRESERVE"]=@"1";
            environment[@"VMVGA_DYNAMIC_RES"]=self.dynamicResolutionEnabled?@"1":@"0";
            if(![environment[@"VMVGA_VSYNC_THREAD"] length])environment[@"VMVGA_VSYNC_THREAD"]=@"FALSE";
            if(![environment[@"VMVGA_HOST_VSYNC_IRQ"] length])environment[@"VMVGA_HOST_VSYNC_IRQ"]=@"1";
            environment[@"VMVGA_D3D9_EXTRA_CAPS"]=@"1";
            if(![self.displayRefreshRate isEqual:@"auto"])
                environment[@"VMVGA_VSYNC_HZ"]=self.displayRefreshRate;
        } else {
            // Standard VGA: keep both VirtIO-GPU and VMware SVGA/HWVSYNC knobs off.
            [environment removeObjectForKey:@"VIM_DISPLAY_GL"];
            [environment removeObjectForKey:@"VKR_VULKAN_LIBRARY"];
            [environment removeObjectForKey:@"LC_HVDBT_VM3D_HWVSYNC"];
            for(NSString *envKey in environment.allKeys)
                if([envKey hasPrefix:@"VMVGA_"])[environment removeObjectForKey:envKey];
        }
        if(!self.screenParamsObserver) {
            __weak VIMSession *weakSession=self;
            self.screenParamsObserver=[NSNotificationCenter.defaultCenter addObserverForName:NSApplicationDidChangeScreenParametersNotification object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification *note){
                [weakSession syncWindowsRefreshRate];
                [weakSession.displayView updateWindowVisibility];
                [weakSession scheduleResize];
            }];
        }
        if(!self.windowScreenObserver&&self.window) {
            __weak VIMSession *weakSession=self;
            self.windowScreenObserver=[NSNotificationCenter.defaultCenter addObserverForName:NSWindowDidChangeScreenNotification object:self.window queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification *note){
                [weakSession syncWindowsRefreshRate];
                [weakSession.displayView updateWindowVisibility];
                [weakSession scheduleResize];
            }];
        }
        if(self.debugLaunchEnvironment.count) {
            NSArray<NSString *> *protectedVirtIOKeys=@[
                @"VK_DRIVER_FILES",@"VK_ICD_FILENAMES",@"DYLD_LIBRARY_PATH",@"AERO_RUNTIME_DIR",@"VMVGA_LIBDIR",
                @"VIM_DISPLAY_GL",@"VIM_DISPLAY_SURFACE_ENDPOINT",@"ANGLE_DEFAULT_PLATFORM",
                @"NPT_BACKEND",@"NEPTUNE_DX_BACKEND",@"VAG_DIRECTX_BACKEND",@"VIM_NEPTUNE_BACKEND",@"D3DMETAL_FRAMEWORK_PATH",@"VAG_D3DMETAL_FRAMEWORK_PATH",
                @"RENDER_SERVER_EXEC_PATH",@"DYLD_FALLBACK_LIBRARY_PATH",@"VKR_VULKAN_LIBRARY"];
            for(NSString *k in self.debugLaunchEnvironment) {
                if([self.launchedWindowsGPU isEqual:@"virtio-gpu"]&&[protectedVirtIOKeys containsObject:k])
                    continue;
                if(!isVMwareSVGA&&([k hasPrefix:@"VMVGA_"]||[k isEqual:@"LC_HVDBT_VM3D_HWVSYNC"]))
                    continue;
                environment[k]=self.debugLaunchEnvironment[k];
            }
        }
        // Re-assert authoritative per-launch GPU/DSE selections after debugLaunchEnvironment.
        environment[@"LC_HVDBT_DSE_COMPAT"]=VIMDriverSignatureCompatEnvValue(self.launchedDriverSignatureCompat?:@"whitelist");
        if([self.launchedWindowsGPU isEqual:@"virtio-gpu"]&&virtioVenusActive&&resolvedVenusVulkanLib.length)
            environment[@"VKR_VULKAN_LIBRARY"]=resolvedVenusVulkanLib;
        self.task.environment=environment;
    } else {
    [environment addEntriesFromDictionary:VIMHybridBaselineEnvironment()];
    environment[@"LC_HVDBT"]=appleSilicon&&!emulation?@"1":@"0";
    if(appleSilicon&&!emulation)
        environment[@"VAG_X87_MODE"]=VIMX87Mode(cpuConfiguration);
    else
        [environment removeObjectForKey:@"VAG_X87_MODE"];
    [self.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] CPU backend: %@\n",
        emulation?@"Emulation (TCG)":appleSilicon?@"Hybrid Hypervisor (TCG fallback)":@"Native Hypervisor"] dataUsingEncoding:NSUTF8StringEncoding]];
    if(appleSilicon&&!emulation)
        [self.log writeData:[[NSString stringWithFormat:@"[ChimeraVM] x87 floating-point mode: %@\n",
            environment[@"VAG_X87_MODE"]] dataUsingEncoding:NSUTF8StringEncoding]];
    if(headlessOpenGL) {
        if(![NSFileManager.defaultManager isReadableFileAtPath:inprocessLibrary]) {
            if(error)*error=VIMSessionError(VIMLocalized(@"vimsession.the-passthroughopengl-command-executor-is-missing", @"The PassthroughOpenGL command executor is missing."));
            [self cleanUp];return NO;
        }
        self.task.arguments=[self.task.arguments arrayByAddingObjectsFromArray:@[@"-device",@"vim-gl-headless"]];
        environment[@"VIM_PASSTHROUGH_OPENGL_INPROCESS_LIBRARY"]=inprocessLibrary;
    }
    if(openGLInprocess) {
        environment[@"VIM_PASSTHROUGH_OPENGL_INPROCESS_LIBRARY"]=inprocessLibrary;
        if(!environment[@"VIM_PASSTHROUGH_OPENGL_INLINE"])environment[@"VIM_PASSTHROUGH_OPENGL_INLINE"]=@"1";
        if(!environment[@"VIM_PASSTHROUGH_OPENGL_SURFACE_IMPORT"])environment[@"VIM_PASSTHROUGH_OPENGL_SURFACE_IMPORT"]=@"1";
        if([@[@"tiger",@"leopard",@"snowleopard"] containsObject:self.machine.guest]&&
           !environment[@"VIM_PASSTHROUGH_OPENGL_MAX_VRAM_MB"])
            environment[@"VIM_PASSTHROUGH_OPENGL_MAX_VRAM_MB"]=@"2047";
        if(!environment[@"VIM_DISPLAY_EVENT_DRIVEN"])environment[@"VIM_DISPLAY_EVENT_DRIVEN"]=@"1";
        if(![environment[@"VIM_OPENGL_VRAM_SERVICE"] length])
            environment[@"VIM_OPENGL_VRAM_SERVICE"]=[@"com.aotianneo.chimeravm.ram." stringByAppendingString:NSUUID.UUID.UUIDString];
        if(![environment[@"VIM_OPENGL_VRAM_ENDPOINT"] length])
            environment[@"VIM_OPENGL_VRAM_ENDPOINT"]=[self.runtimeDirectory stringByAppendingPathComponent:@"vram-endpoint.plist"];
        if(![environment[@"VIM_OPENGL_DISPLAY_ENDPOINT"] length])
            environment[@"VIM_OPENGL_DISPLAY_ENDPOINT"]=[self.runtimeDirectory stringByAppendingPathComponent:@"graphics-endpoint.plist"];
    }
    environment[@"VIM_INPUT_BACKPRESSURE"]=@"1";
    [environment removeObjectForKey:@"VIM_E1000_LINK_HISTORY"];
    if([NSProcessInfo.processInfo.arguments containsObject:@"--record-network-history"])
        environment[@"VIM_E1000_LINK_HISTORY"]=@"1";
    // Host tuning must not leak between development launches or architectures.
    for(NSString *key in environment.allKeys)
        if([key hasPrefix:@"PVG_"])[environment removeObjectForKey:key];
    [environment removeObjectForKey:@"DYLD_INSERT_LIBRARIES"];
    [environment removeObjectForKey:@"VIM_INSTALLER_DISPLAY_SOCKET"];
    [environment removeObjectForKey:@"VIM_DISPLAY_REFRESH_MS"];
    [environment addEntriesFromDictionary:@{@"PVG_OOP_HELPER":helper,@"PVG_OOP_DONOR":donor,
        @"PVG_APP_DISPLAY_SOCKET":self.displayConnection.socketPath,@"PVG_TCG_TSO":@"0",
        @"PVG_TCG_LAZY_JMP_CACHE":@"1",@"PVG_TCG_KEEP_PHYS_TLB":@"1",@"PVG_TCG_INLINE_JMP_CACHE":@"1",
        @"PVG_TCG_NATIVE_FP_FLAGS":@"0",@"PVG_TCG_NATIVE_PACKED_FP":@"1",@"PVG_TCG_NATIVE_EXACT_FP":@"1",
        // Panel capability, not the current logical mode. Creating a1x-only
        // PVG panel prevents macOS from advertising any2x mode for a later
        // live Retina selection. The guest-display tool selects1x or2x.
        @"PVG_OOP_SCALE_FACTOR":@"2",@"PVG_APP_DISPLAY_SCALE":@"2",
        @"PVG_PRESERVE_IOSURFACE":@"1",@"PVG_SHADOW_COALESCE":@"1",
        @"PVG_SHADOW_MAX_CHUNK":@"1048576",@"PVG_SHADOW_TEXTURE_PAGING":@"1"}];
    // The framework cannot raw-blit packed multisample depth/stencil. The
    // ordered transfer adapter was qualified in the CLI harness, but omitted
    // when that harness became this app. Keep its quiet path enabled on Intel;
    // it preserves samples and the original command-buffer event ordering.
    if(!appleSilicon)environment[@"PVG_TEST_MSAA_TRANSFER"]=@"1";
    if(installerDisplay) {
        [environment removeObjectForKey:@"PVG_APP_DISPLAY_SOCKET"];
        environment[@"VIM_INSTALLER_DISPLAY_SOCKET"]=self.displayConnection.socketPath;
        if(openGLDirectDisplay) {
            // The ordinary embedded display defaults to a 30-ms poll. That
            // caps the accelerated research scanout at ~33 Hz before any
            // rendering/ACK cost. This does not change supported guest paths.
            NSInteger interval=[NSUserDefaults.standardUserDefaults integerForKey:@"VIMLegacyDisplayRefreshMS"];
            environment[@"VIM_DISPLAY_REFRESH_MS"]=[NSString stringWithFormat:@"%ld",(long)(interval>=5&&interval<=1000?interval:16)];
        }
    }
    // These caches/fast paths are guarded by architectural MMU conditions,
    // not by guest macOS version. The AIR repair is genuinely Mojave-only.
    if(mojave)environment[@"PVG_HOST_AIR_LLVM"]=llvm;
    [environment addEntriesFromDictionary:@{@"PVG_TCG_ALTERNATE_LOOKUP":@"1",
        @"PVG_TCG_PCID_CONTEXTS":@"1",@"PVG_TCG_CONTEXT_JMP_CACHE":@"1",@"PVG_TCG_FAST_PTW":@"1",
        @"PVG_TCG_TLB_FLOOR_BITS":@"12",@"PVG_TCG_TLB_FLOOR_MASK":@"4"}];
    if(!appleSilicon)for(NSString *key in environment.allKeys)
        if([key hasPrefix:@"PVG_TCG_"]||[key hasPrefix:@"PVG_SHADOW_"]||[key hasPrefix:@"PVG_OOP_"]||[key isEqual:@"PVG_HOST_AIR_LLVM"]||[key isEqual:@"PVG_PRESERVE_IOSURFACE"])
            [environment removeObjectForKey:key];
    referenceTCG=VIMApplyTCGReferenceEnvironment(environment,appleSilicon,emulation,NSProcessInfo.processInfo.arguments);
    if(self.debugLaunchEnvironment.count)[environment addEntriesFromDictionary:self.debugLaunchEnvironment];
    self.task.environment=environment;
    }
    if(!windowsGuest&&![self.machine prepareUpdaterDisplayForBoot:error]){[self cleanUp];return NO;}
    NSString *logPath=[self.machine.URL.path stringByAppendingPathComponent:@"State/session.log"];
    if(![NSFileManager.defaultManager fileExistsAtPath:logPath]) [NSFileManager.defaultManager createFileAtPath:logPath contents:nil attributes:nil];
    self.log=[NSFileHandle fileHandleForWritingAtPath:logPath];
    if(!self.log) { if(error)*error=VIMSessionError(VIMLocalized(@"session.could-not-open-the-vm-session-log", @"Could not open the VM session log."));[self cleanUp];return NO; }
    [self.log seekToEndOfFile];self.task.standardOutput=self.log;self.task.standardError=self.log;
    NSString *memoryOrdering=emulation?@"normal runtime barriers (TCG)":
        appleSilicon?@"Apple Silicon hardware TSO (HVDBT)":
        @"native x86-64 TSO (HVF)";
    [self.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] Memory ordering: %@\n",memoryOrdering] dataUsingEncoding:NSUTF8StringEncoding]];
    if(windowsGuest&&appleSilicon&&!emulation&&[environment[@"VAG_X87_MODE"] length])
        [self.log writeData:[[NSString stringWithFormat:@"[ChimeraVM] x87 floating-point mode: %@\n",environment[@"VAG_X87_MODE"]] dataUsingEncoding:NSUTF8StringEncoding]];
    if(referenceTCG)[self.log writeData:[@"\n[ChimeraVM] Development TCG control: optional CPU fast paths disabled; graphics unchanged.\n" dataUsingEncoding:NSUTF8StringEncoding]];
    [self.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] %@ runtime: %@\n",
        root.length?@"Development override":@"Bundled",qemu] dataUsingEncoding:NSUTF8StringEncoding]];
    if(win11UnattendLog.length)
        [self.log writeData:[[NSString stringWithFormat:@"[ChimeraVM] %@\n",win11UnattendLog] dataUsingEncoding:NSUTF8StringEncoding]];
    if(xpUnattendLog.length)
        [self.log writeData:[[NSString stringWithFormat:@"[ChimeraVM] %@\n",xpUnattendLog] dataUsingEncoding:NSUTF8StringEncoding]];
    if(prioPagesLog.length)
        [self.log writeData:[[NSString stringWithFormat:@"[ChimeraVM] %@\n",prioPagesLog] dataUsingEncoding:NSUTF8StringEncoding]];
    if(gpuLaunchLog.length)
        [self.log writeData:[[NSString stringWithFormat:@"[ChimeraVM] %@\n",gpuLaunchLog] dataUsingEncoding:NSUTF8StringEncoding]];
    if(neptuneLaunchLog.length)
        [self.log writeData:[[NSString stringWithFormat:@"[ChimeraVM] %@\n",neptuneLaunchLog] dataUsingEncoding:NSUTF8StringEncoding]];
    if(dseLaunchLog.length)
        [self.log writeData:[[NSString stringWithFormat:@"[ChimeraVM] %@\n",dseLaunchLog] dataUsingEncoding:NSUTF8StringEncoding]];
    if(tpmLaunchLog.length)
        [self.log writeData:[[NSString stringWithFormat:@"[ChimeraVM] %@\n",tpmLaunchLog] dataUsingEncoding:NSUTF8StringEncoding]];
    if(self.bootToFirmwareOnStart)
        [self.log writeData:[(self.supportsSeaBIOSBootMenu?
            @"[ChimeraVM] Booting into SeaBIOS boot menu\n":
            @"[ChimeraVM] Booting into UEFI firmware setup\n") dataUsingEncoding:NSUTF8StringEncoding]];
    if(VIMGuestSupportsBatteryPassthrough(self.machine.guest)&&[config[@"PassPowerStatus"] boolValue]&&VIMHostHasInternalBattery())
        [self.log writeData:[@"[ChimeraVM] Battery passthrough: enabled (ACPI PNP0C0A + ACPI0003)\n" dataUsingEncoding:NSUTF8StringEncoding]];
    if(self.preservedUSBDevices.count) {
        NSArray<NSDictionary *> *requestedUSB=self.preservedUSBDevices;
        self.preservedUSBDevices=nil;
        NSArray<NSDictionary *> *hostDevices=VIMHostUSBDevices();
        NSMutableArray *protected=[NSMutableArray arrayWithObject:NSBundle.mainBundle.bundleURL];
        [protected addObjectsFromArray:VIMLibraryLocation.configuredURLs];
        for(VIMSession *other in sessions.allValues)if(other.machine.URL)[protected addObject:other.machine.URL];
        if(self.machine.URL)[protected addObject:self.machine.URL];
        NSMutableDictionary<NSString *,NSMutableSet<NSString *> *> *occupied=VIMOccupiedUSBPortsFromArguments(self.task.arguments);
        NSMutableArray<NSString *> *usbArguments=[NSMutableArray array];
        self.pendingBootUSBAttachments=[NSMutableArray array];
        [self ensureUSBClient];
        for(NSDictionary *preserved in requestedUSB) {
            NSDictionary *matched=nil;
            BOOL locationOccupiedByDifferentDevice=NO;
            for(NSDictionary *candidate in hostDevices) {
                if(VIMHostUSBDeviceMatchesPreserved(candidate,preserved)) {
                    matched=candidate;
                    break;
                }
                if([candidate[@"LocationID"] isEqual:preserved[@"LocationID"]]) {
                    locationOccupiedByDifferentDevice=YES;
                }
            }
            if(!matched&&locationOccupiedByDifferentDevice) {
                [self.log writeData:[[NSString stringWithFormat:@"[ChimeraVM] Skipped preserved USB device \"%@\" on restart (port now holds a different device).\n",
                    preserved[@"Name"]?:preserved[@"Identifier"]?:@"unknown"] dataUsingEncoding:NSUTF8StringEncoding]];
                continue;
            }
            if(matched) {
                NSError *storageError=nil;
                NSMutableDictionary *checked=[matched mutableCopy];
                if(![VIMUSBTrimmedStringProperty(matched[@"SerialNumber"]) length])checked[@"RequireExactRegistryEntry"]=@YES;
                NSDictionary *storage=VIMHostUSBStorageInfo(checked,protected,&storageError);
                if(storage&&[storage[@"Protected"] boolValue]) {
                    [self.log writeData:[[NSString stringWithFormat:@"[ChimeraVM] Skipped preserved USB device \"%@\" on restart (%@).\n",
                        matched[@"Name"]?:@"unknown",storageError.localizedDescription?:@"contains protected app or VM library"] dataUsingEncoding:NSUTF8StringEncoding]];
                    continue;
                }
            }
            // If matched is temporarily nil right after the previous worker's
            // libusb_close(), or lacks StorageInterface during re-enumeration,
            // merge preserved storage/speed metadata so controller routing and
            // bulk-only compatibility stay intact while waiting in -S prelaunch.
            NSDictionary *seed=VIMMergePreservedUSBDeviceMetadata(matched,preserved);
            NSError *prepError=nil;
            NSDictionary *prepared=[self.usbClient prepareBootDevice:seed directory:self.runtimeDirectory occupiedPorts:occupied error:&prepError];
            if(!prepared) {
                [self.log writeData:[[NSString stringWithFormat:@"[ChimeraVM] Could not prepare preserved USB device \"%@\" for boot (%@).\n",
                    seed[@"Name"]?:@"unknown",prepError.localizedDescription?:@"unknown error"] dataUsingEncoding:NSUTF8StringEncoding]];
                continue;
            }
            NSString *bus=prepared[@"Bus"],*port=prepared[@"Port"];
            if(bus.length&&port.length) {
                NSMutableSet<NSString *> *busPorts=occupied[bus]?:[NSMutableSet set];
                [busPorts addObject:port];
                occupied[bus]=busPorts;
            }
            [usbArguments addObjectsFromArray:prepared[@"Arguments"]];
            [self.pendingBootUSBAttachments addObject:prepared];
            [self.log writeData:[[NSString stringWithFormat:@"[ChimeraVM] Prepared preserved USB device \"%@\" for boot on %@ port %@.\n",
                seed[@"Name"]?:@"unknown",bus?:@"?",port?:@"?"] dataUsingEncoding:NSUTF8StringEncoding]];
        }
        if(usbArguments.count) {
            NSMutableArray *updated=[self.task.arguments mutableCopy];
            [updated addObjectsFromArray:usbArguments];
            VIMEnsureStartPausedFlag(updated,&hasStartPausedFlag);
            self.task.arguments=updated;
        } else {
            self.pendingBootUSBAttachments=nil;
        }
    }
    self.task.terminationHandler=^(NSTask *task){dispatch_async(dispatch_get_main_queue(), ^{
        VIMSession *session=weakSelf;if(!session||session.task!=task)return;
        session.displayView.inputHandler=nil;
        [session.control drainLifecycleEventsAfterExitWithCompletion:^{
        session.status.stringValue=[NSString stringWithFormat:VIMLocalized(@"ui.stopped-exit-d", @"Stopped (exit %d)"),task.terminationStatus];
        BOOL forcedReset=session.forceResetRequested;
        BOOL firmwareReboot=session.relaunchToFirmware&&!session.shutdownRequested&&!session.closeAfterShutdown;
        BOOL guestReboot=(session.relaunchForGuestReboot||forcedReset)&&!session.shutdownRequested&&!session.closeAfterShutdown;
        NSMutableArray *recent=[NSMutableArray array];
        for(NSDate *date in session.recentGuestReboots)if(-date.timeIntervalSinceNow<60)[recent addObject:date];
        BOOL rebootLoop=guestReboot&&!forcedReset&&recent.count>=6;
        if(rebootLoop)guestReboot=NO;
        if(guestReboot)[recent addObject:NSDate.date];session.recentGuestReboots=recent;
        BOOL graphicsRestart=session.relaunchForGraphics&&!session.shutdownRequested&&!session.closeAfterShutdown;
        BOOL relaunch=(graphicsRestart||guestReboot)&&(forcedReset||(task.terminationReason==NSTaskTerminationReasonExit&&task.terminationStatus==0));
        BOOL preserveExpressRelaunch=(relaunch&&session.expressState!=nil&&session.expressState.isActive);
        session.displayView.displaySleeping=YES;
        if(preserveExpressRelaunch) {
            [session.expressState noteRebootTransitionStarted];
            [session.expressState saveWithError:nil];
            if(session.expressOverlayView) {
                session.expressOverlayView.scrimText=VIMLocalized(@"express.overlay.scrim.restarting", @"Restarting Windows…");
                session.expressOverlayView.scrimVisible=YES;
            }
            session.statePanel.hidden=YES;
        } else {
            if(session.expressState.isActive) {
                [session.expressState saveWithError:nil];
            }
            [session detachExpressOverlayAnimated:NO duration:0.0 completion:nil];
            session.stateLabel.stringValue=task.terminationStatus==0?VIMLocalized(@"session.this-mac-is-shut-down", @"This virtual machine is shut down."):VIMLocalized(@"session.this-mac-stopped-unexpectedly-you-can-start-it-again-or", @"This virtual machine stopped unexpectedly. You can start it again or inspect Session Details.");
            session.statePanel.hidden=NO;session.stateAction.hidden=NO;
        }
        session.forceResetRequested=NO;
        session.relaunchToFirmware=NO;
        session.relaunchForGraphics=NO;session.relaunchForGuestReboot=NO;
        NSURL *waitingURL=relaunch?session.pendingHostConnectionURL:nil;
        void (^waitingCompletion)(NSError *)=relaunch?session.pendingHostConnectionCompletion:nil;
        if(relaunch){session.pendingHostConnectionURL=nil;session.pendingHostConnectionCompletion=nil;}
        NSMutableArray<NSDictionary *> *preservedUSB=nil;
        if(relaunch&&(session.usbAttachedDevices.count||session.pendingBootUSBAttachments.count)) {
            preservedUSB=[NSMutableArray array];
            NSMutableSet<NSString *> *seen=[NSMutableSet set];
            for(NSString *identifier in session.usbAttachedDevices) {
                NSDictionary *device=session.usbAttachedDevices[identifier];
                if([device isKindOfClass:NSDictionary.class]&&![seen containsObject:identifier]) {
                    [seen addObject:identifier];
                    [preservedUSB addObject:device];
                }
            }
            for(NSDictionary *prepared in session.pendingBootUSBAttachments) {
                NSDictionary *device=prepared[@"Device"];
                NSString *identifier=prepared[@"Identifier"];
                if([device isKindOfClass:NSDictionary.class]&&identifier.length&&![seen containsObject:identifier]) {
                    [seen addObject:identifier];
                    [preservedUSB addObject:device];
                }
            }
        }
        session.shutdownButton.enabled=NO;
        NSError *publicationError=[session cleanUp];
        if(!relaunch&&task.terminationReason==NSTaskTerminationReasonExit&&task.terminationStatus==0)[session showStoppedScreen];
        if(rebootLoop)VIMPresentError(VIMSessionError(VIMLocalized(@"session.this-mac-restarted-repeatedly-and-was-stopped-open-session-details", @"This Mac restarted repeatedly and was stopped. Open Session Details to check its boot log, then try starting it again.")),session.window);
        if(session.closeAfterShutdown&&task.terminationReason==NSTaskTerminationReasonExit&&task.terminationStatus==0)[session.window close];
        if(!relaunch&&publicationError.userInfo[@"RetryMachine"])
            VIMPresentError(publicationError,session.closeAfterShutdown?nil:session.window);
        // Successful openMachine publishes its own library notification once
        // the replacement owns the session lock. Do not invite background
        // maintenance into the gap between cleanup and that acquisition.
        if(!relaunch)[NSNotificationCenter.defaultCenter postNotificationName:@"VIMLibraryChanged" object:nil];
        if(relaunch) {
            NSError *failure=nil;
            VIMMachine *fresh=[VIMMachine loadURL:session.machine.URL error:&failure];
            NSWindow *previousWindow=session.window;NSRect previousFrame=previousWindow.frame;
            // The new session chooses its own safe display hardware. A valid
            // setup/privacy restart must also work before graphics publishing;
            // requiring acceleration here strands an otherwise bootable VM.
            if(fresh&&[VIMSession openMachine:fresh bootToFirmware:firmwareReboot preservedUSBDevices:preservedUSB error:&failure]) {
                VIMSession *replacement=sessions[SessionKey(fresh)];
                replacement.pendingHostConnectionURL=waitingURL;replacement.pendingHostConnectionCompletion=waitingCompletion;
                if(guestReboot)replacement.recentGuestReboots=recent;
                [replacement.window setFrame:previousFrame display:YES];
                if(replacement.window!=previousWindow)[previousWindow close];
            } else {
                if(preserveExpressRelaunch) {
                    [session showStoppedScreen];
                    if(failure)VIMPresentError(failure,session.window);
                }
                session.guestStatus.stringValue=failure.localizedDescription?:VIMLocalized(@"session.restart-paused-graphics-installation-needs-recovery", @"Restart paused: graphics installation needs recovery.");
                [NSNotificationCenter.defaultCenter postNotificationName:@"VIMLibraryChanged" object:nil];
                if(waitingCompletion)waitingCompletion(failure?:VIMSessionError(VIMLocalized(@"session.the-virtual-mac-couldn-t-restart-to-open-the-connection", @"The virtual Mac couldn’t restart to open the connection.")));
            }
        }
        }];
    });};
    if(![self.task launchAndReturnError:error]) { [self cleanUp];return NO; }
    [self.precisionTouchpad start];
    [self publishDebugSessionSnapshot];
    [self.class syncPerformanceMonitorForSession:self];
    [self.performanceMonitor noteSessionStateChanged];
    if(windowsGuest) {
        [self.displayConnection bindSurfaceRendererPID:self.task.processIdentifier];
        if([self.launchedWindowsGPU isEqual:@"virtio-gpu"]&&windowsSurfaceService.length&&self.runtimeDirectory.length) {
            NSString *endpointPath=[self.runtimeDirectory stringByAppendingPathComponent:@"display-surface-endpoint.plist"];
            NSDictionary *dirAttrs=[NSFileManager.defaultManager attributesOfItemAtPath:self.runtimeDirectory error:NULL];
            BOOL privateDir=[dirAttrs[NSFileType] isEqual:NSFileTypeDirectory]&&
                [dirAttrs[NSFileOwnerAccountID] unsignedIntValue]==getuid()&&
                !([dirAttrs[NSFilePosixPermissions] unsignedIntValue]&0077);
            NSDictionary *desc=@{@"Version":@1,@"Service":windowsSurfaceService,@"RendererPID":@(self.task.processIdentifier)};
            if(privateDir&&[desc writeToFile:endpointPath atomically:YES]) {
                [NSFileManager.defaultManager setAttributes:@{NSFilePosixPermissions:@0600} ofItemAtPath:endpointPath error:NULL];
            }
        }
    }
    if(openGLInprocess) {
        rendererPID=[NSString stringWithFormat:@"%d",self.task.processIdentifier];
        if(!VIMPrepareOpenGLSurfaceEndpoint(self.displayConnection,self.task.processIdentifier,self.runtimeDirectory,error)) {
            [self.task terminate];[self cleanUp];return NO;
        }
    }
    if(openGLDirectDisplay) {
        NSDictionary *env=self.task.environment;
        NSString *service=env[@"VIM_OPENGL_VRAM_SERVICE"],*endpoint=env[@"VIM_OPENGL_VRAM_ENDPOINT"];
        int pid=0;NSScanner *scanner=[NSScanner scannerWithString:rendererPID?:@""];
        if(service.length && endpoint.length && [scanner scanInt:&pid] && scanner.isAtEnd && pid>0) {
            NSDictionary *attributes=[NSFileManager.defaultManager attributesOfItemAtPath:endpoint.stringByDeletingLastPathComponent error:NULL];
            BOOL privateDirectory=[attributes[NSFileType] isEqual:NSFileTypeDirectory] &&
                [attributes[NSFileOwnerAccountID] unsignedIntValue]==getuid() &&
                !([attributes[NSFilePosixPermissions] unsignedIntValue]&0077);
            NSDictionary *description=@{@"Version":@1,@"Service":service,@"RendererPID":@(pid),@"ProducerPID":@(self.task.processIdentifier)};
            if(!privateDirectory || ![description writeToFile:endpoint atomically:YES] ||
               ![NSFileManager.defaultManager setAttributes:@{NSFilePosixPermissions:@0600} ofItemAtPath:endpoint error:NULL]) {
                if(openGLInprocess) {
                    if(error)*error=VIMSessionError(VIMLocalized(@"session.the-graphics-memory-connection-could-not-be-prepared", @"The graphics memory connection could not be prepared."));
                    [self.task terminate];[self cleanUp];return NO;
                }
                [self.log writeData:[@"\n[ChimeraVM] Shared graphics memory endpoint unavailable; using copied graphics fallback.\n" dataUsingEncoding:NSUTF8StringEncoding]];
            }
        }
    }
    if(!windowsGuest&&[config[@"FileSharingEnabled"] boolValue]&&[VIMNetworkMode(config) isEqual:@"shared"]) {
        self.smbService=[[VIMSMBService alloc] initWithMachine:self.machine port:[config[@"FileSharingPort"] unsignedShortValue]];
        NSError *sharingError=nil;
        if(![self.smbService start:&sharingError])[self.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] %@\n",sharingError.localizedDescription] dataUsingEncoding:NSUTF8StringEncoding]];
    }
    if(windowsGuest&&(VIMSharedFoldersEnabled()||VIMDragAndDropEnabled())) {
        NSArray *folders=VIMActiveWindowsShares(config);
        // Keep HTTP server alive for /_vag_drop/; only expose WebDAV folders immediately when VirtIO-FS is not attached.
        self.sharedFolderServer=[[VIMSharedFolderServer alloc] initWithFolders:self.virtioFsDeviceAttached?@[] : folders];
        __weak VIMSession *sfWeak=self;
        self.sharedFolderServer.onDropBytesServed=^(NSString *token,uint64_t bytesServed,uint64_t totalBytes,NSString *currentRelativePath){
            [sfWeak updateFileTransferProgressForDropID:token bytesTransferred:bytesServed totalBytes:totalBytes currentName:currentRelativePath];
        };
        NSError *sfError=nil;
        if(![self.sharedFolderServer start:&sfError]) {
            [self.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] SharedFolderServer failed: %@\n",sfError.localizedDescription] dataUsingEncoding:NSUTF8StringEncoding]];
        }
    }
    [self updateInstallationActivity];
    if(VIMLaunchedInBackground()){(void)self.window;[self.window orderBack:nil];}
    else {[self showWindow:nil];[self.window makeKeyAndOrderFront:nil];}
    [self.displayView updateWindowVisibility];
    if(windowsGuest)[self syncWindowsRefreshRate];
    [self updateVMActivity];
    if(windowsGuest) {
        [self.thumbnailTimer invalidate];
        self.thumbnailTimer=[NSTimer scheduledTimerWithTimeInterval:60.0 repeats:YES block:^(NSTimer *timer){
            VIMSession *s=weakSelf;
            if(s&&s.window.visible&&!s.displayView.displaySleeping)[s captureLibraryThumbnailForced:NO];
        }];
    }
    dispatch_async(dispatch_get_main_queue(),^{ [weakSelf.displayView updateWindowVisibility];[weakSelf updateVMActivity]; });
    if(unavailableImages.count) {
        NSError *failure=nil;
        BOOL forgotten=[self.machine saveCollectionEdit:VIMForgetImages(unavailableImages) error:&failure];
        NSAlert *alert=[NSAlert new];
        alert.messageText=forgotten?(unavailableImages.count==1?VIMLocalized(@"session.an-unavailable-image-was-disconnected", @"An unavailable image was disconnected"):VIMLocalized(@"session.unavailable-images-were-disconnected", @"Unavailable images were disconnected")):VIMLocalized(@"session.an-image-couldn-t-be-found", @"An image couldn’t be found");
        NSMutableArray *names=[NSMutableArray new];
        for(NSNumber *slot in [unavailableImages.allKeys sortedArrayUsingSelector:@selector(compare:)])[names addObject:[unavailableImages[slot] lastPathComponent]];
        alert.informativeText=[NSString stringWithFormat:VIMLocalized(@"session.your-virtual-mac-started-without", @"Your virtual Mac started without %@. %@"),[names componentsJoinedByString:@", "],
            forgotten?VIMLocalized(@"session.to-reconnect-an-image-choose-its-current-location-when-its", @"To reconnect an image, choose its current location when its file or drive is available."):VIMLocalized(@"session.its-saved-selection-couldn-t-be-cleared-you-can-still", @"Its saved selection couldn’t be cleared. You can still disconnect it from CD/DVD or choose it again when its drive is available.")];
        [alert addButtonWithTitle:VIMLocalized(@"common.ok", @"OK")];[alert addButtonWithTitle:VIMLocalized(@"settings.connect-image", @"Connect Image…")];
        VIMPresentAlert(alert,self.window,^(NSModalResponse response){
            if(response==NSAlertSecondButtonReturn)[VIMSession chooseOpticalMediaForMachine:self.machine window:self.window];
        });
    }
    self.resizeArmed=windowsGuest||!installerDisplay||(openGLDirectDisplay&&!classicInstaller);
    BOOL launchNetworkDisconnected=(config[@"NetworkConnected"]&&![config[@"NetworkConnected"] boolValue]);
    BOOL launchPausedAtStart=hasStartPausedFlag;
    self.startupCoordinationPending=launchPausedAtStart;
    [self updatePauseToolbarItem];
    [self connectControlWithCompletion:^(NSError *failure){
        VIMSession *session=weakSelf;if(!session.task.running)return;
        if(failure&&launchPausedAtStart) {
            [session abortFailedPausedStartupWithError:failure];
            return;
        }
        session.status.stringValue=failure?failure.localizedDescription:VIMLocalized(@"session.running", @"Running");
        session.shutdownButton.enabled=(failure==nil)&&!launchPausedAtStart;
        if(!failure){[session.window.contentView layoutSubtreeIfNeeded];[session scheduleResize];}
        // Seed the known installed/installer range before delivering input;
        // the later bound-driver observation can still override it.
        session.legacyTabletGuest=VIMUsesLegacyTabletCalibration(session.machine.guest);
        session.legacyTabletObserved=NO;session.legacyTabletObservationAttempts=0;
        session.tigerUpdateIgnoresChecked=NO;session.tigerUpdateIgnoresFailures=0;
        session.automaticTabletTrim=VIMInitialTabletTrim(session.machine.guest,classicInstaller);
        session.tabletTrim=session.machine.windowsGuest?0:VIMConfiguredTabletTrim(session.machine.editableConfiguration,session.automaticTabletTrim);
        session.displayView.releaseWithControlOption=![session.machine.editableConfiguration[@"InputReleaseShortcut"] isEqual:@"command-option"];
        session.displayView.relativeMouseRawInput=session.machine.relativeMouseRawInputEnabled;
        if(session.machine.windowsGuest)
            session.displayView.windowsKeyboardMapping=VIMWindowsKeyboardMappingFromConfig(session.machine.editableConfiguration);
        if(!failure) {
            session.displayView.relativeMouseModeObserver=^{
                [weakSelf.inputCoalescer flushNow];
                [weakSelf updateInputCoalescerInterval];
                [weakSelf retirePointerSelection];
                [weakSelf selectPointerDevice];
                [weakSelf installWindowControls:weakSelf.task.running];
            };
            [session installInputHandler];
        }
        if(!failure) {
            BOOL networkDisconnected=launchNetworkDisconnected;
            BOOL hasBootUSB=session.pendingBootUSBAttachments.count>0;
            BOOL pausedAtLaunch=launchPausedAtStart;
            void (^finishStartup)(void)=^{
                VIMSession *live=weakSelf;
                if(!live||!live.task.running)return;
                if(pausedAtLaunch&&(live.shutdownRequested||live.forceResetRequested)) {
                    [live abortFailedPausedStartupWithError:nil];
                    return;
                }
                if(!pausedAtLaunch) {
                    live.startupCoordinationPending=NO;
                    live.shutdownButton.enabled=YES;
                    [live updatePauseToolbarItem];
                    [live refreshRunState];
                    if(windowsGuest&&live.bootToFirmwareOnStart)[live startBootMenuKeyInjection];
                    return;
                }
                [live completePausedStartupWithNetworkDisconnected:networkDisconnected windowsGuest:windowsGuest remainingAttempts:2];
            };
            void (^attachBootUSBThenResume)(void)=^{
                VIMSession *live=weakSelf;
                if(!live||!live.task.running)return;
                if(live.shutdownRequested||live.forceResetRequested){finishStartup();return;}
                if(!hasBootUSB){finishStartup();return;}
                NSArray<NSDictionary *> *bootList=[live.pendingBootUSBAttachments copy];
                live.usbOperationPending=YES;
                [live ensureUSBClient];
                [live.usbClient prepareWithCompletion:^(NSError *prepError){
                    VIMSession *ready=weakSelf;
                    if(!ready||!ready.task.running){ready.usbOperationPending=NO;return;}
                    if(ready.shutdownRequested||ready.forceResetRequested) {
                        ready.usbOperationPending=NO;
                        finishStartup();
                        return;
                    }
                    if(prepError) {
                        [ready.log writeData:[[NSString stringWithFormat:@"[ChimeraVM] Skipping preserved boot USB devices (helper unavailable: %@).\n",
                            prepError.localizedDescription?:@"unknown error"] dataUsingEncoding:NSUTF8StringEncoding]];
                        [ready abortBootUSBDevices:bootList fromIndex:0 completion:^{
                            VIMSession *doneSession=weakSelf;
                            if(!VIMShouldPreserveResetOnPrelaunchAbort(doneSession.forceResetRequested,doneSession.shutdownRequested))
                                doneSession.pendingBootUSBAttachments=nil;
                            doneSession.usbOperationPending=NO;
                            [doneSession refreshUSBToolbar:nil];
                            finishStartup();
                        }];
                        return;
                    }
                    NSMutableArray *protected=[NSMutableArray arrayWithObject:NSBundle.mainBundle.bundleURL];
                    [protected addObjectsFromArray:VIMLibraryLocation.configuredURLs];
                    for(VIMSession *other in sessions.allValues)if(other.machine.URL)[protected addObject:other.machine.URL];
                    if(ready.machine.URL)[protected addObject:ready.machine.URL];
                    [ready attachBootUSBDevices:bootList index:0 protected:protected completion:^{
                        VIMSession *doneSession=weakSelf;
                        if(!VIMShouldPreserveResetOnPrelaunchAbort(doneSession.forceResetRequested,doneSession.shutdownRequested))
                            doneSession.pendingBootUSBAttachments=nil;
                        doneSession.usbOperationPending=NO;
                        [doneSession refreshUSBToolbar:nil];
                        finishStartup();
                    }];
                }];
            };
            if(networkDisconnected) {
                [session applyInitialNetworkLinkDownWithRemainingAttempts:2 completion:^(NSError *linkError){
                    VIMSession *cur=weakSelf;
                    if(!cur||!cur.task.running)return;
                    if(linkError) {
                        VIMHandleInitialNetworkLinkDownFailure(
                            linkError,
                            cur.pendingBootUSBAttachments,
                            ^BOOL{
                                VIMSession *live=weakSelf;
                                return live&&VIMShouldPreserveResetOnPrelaunchAbort(live.forceResetRequested,live.shutdownRequested);
                            },
                            ^(NSArray<NSDictionary *> *bootList,void (^done)(void)){
                                VIMSession *live=weakSelf;
                                if(!live){done();return;}
                                live.usbOperationPending=YES;
                                [live abortBootUSBDevices:bootList fromIndex:0 completion:done];
                            },
                            ^(NSError *abortError){
                                [weakSelf abortFailedPausedStartupWithError:abortError];
                            });
                        return;
                    }
                    attachBootUSBThenResume();
                }];
            } else {
                attachBootUSBThenResume();
            }
            // A newly opened guest accepts typing immediately, without requiring
            // a mouse click on its framebuffer first. Don't steal focus if the
            // user has already switched to another window during startup.
            if(session.window.isKeyWindow&&!session.expressInputLocked){[session.window makeFirstResponder:session.displayView];[session.displayView captureInput];}
            [session refreshRunState];
            [session refreshGuestStatus];
            if(windowsGuest)[session startWindowsGuestAgent];
            if(windowsGuest&&session.expressState.isActive) {
                [session startExpressMonitoring];
                if(session.expressState.manualTakeover)[session showExpressManualControlBanner];
            } else if(session.expressFloppyAttached&&session.machine.isWindowsExpressInstalling) {
                [session showExpressManualControlBanner];
            }
            session.statusTimer=[NSTimer scheduledTimerWithTimeInterval:1 repeats:YES block:^(NSTimer *timer){
                [weakSelf refreshRunState];
                [weakSelf servicePendingHostConnection];
                [weakSelf serviceDiagnosticRequest];
            }];
            NSArray *args=NSProcessInfo.processInfo.arguments;
            NSUInteger debug=[args indexOfObject:@"--guest-diagnostics"];
            NSUInteger target=NSNotFound;
            for(NSString *operation in @[@"--open-vm",@"--repair-vm",@"--install-vm",@"--prepare-vm"])
                if(target==NSNotFound)target=[args indexOfObject:operation];
            BOOL selected=target!=NSNotFound&&target+1<args.count&&
                [[args[target+1] stringByResolvingSymlinksInPath] isEqual:session.machine.URL.URLByResolvingSymlinksInPath.path];
            if([args containsObject:@"--guest-diagnostics-root"])
                session.diagnosticDirectory=VIMMultiMachineDiagnosticDirectory(args,session.machine);
            else if(selected&&debug!=NSNotFound&&debug+1<args.count&&[args[debug+1] isAbsolutePath])
                session.diagnosticDirectory=args[debug+1];
            if(session.windowsAgent)session.windowsAgent.devRpcAllowed=(session.diagnosticDirectory.length>0);
            if(session.diagnosticDirectory) {
                NSDictionary *identity=@{@"Session":session.runtimeDirectory.lastPathComponent};
                [[NSJSONSerialization dataWithJSONObject:identity options:0 error:nil]
                    writeToFile:[session.diagnosticDirectory stringByAppendingPathComponent:@"Session.json"] atomically:YES];
                session.diagnosticTimer=[NSTimer scheduledTimerWithTimeInterval:0.05 repeats:YES block:^(NSTimer *timer){
                    [weakSelf serviceDiagnosticRequest];
                }];
            }
            if(windowsGuest&&!session.diagnosticDirectory.length&&!session.expressState.isActive)[session scheduleWindowsGuestToolsFirstRunPrompt];
        }
    }];
    return YES;
}
- (void)connectControlWithCompletion:(void (^)(NSError *))completion {
    NSTimeInterval deadline=self.startupCoordinationPending?(NSProcessInfo.processInfo.systemUptime+45.0):0;
    [self connectControlWithDeadline:deadline completion:completion];
}
- (void)connectControlWithDeadline:(NSTimeInterval)deadline completion:(void (^)(NSError *))completion {
    if(!self.task.running)return;
    __weak VIMSession *weakSelf=self;
    [self.control connectWithCompletion:^(NSError *error){
        VIMSession *session=weakSelf;if(!session.task.running)return;
        if(!error){completion(nil);return;}
        if(deadline>0&&NSProcessInfo.processInfo.systemUptime>=deadline) {
            completion(error);
            return;
        }
        // Cold Rosetta startup / busy TCG can outlast the initial greeting.
        // Retry the same authenticated app-owned socket, not guest services.
        // Otherwise a visible installer can permanently have no input handler.
        session.status.stringValue=error.localizedDescription;
        [session.controlRetryTimer invalidate];
        session.controlRetryTimer=[NSTimer scheduledTimerWithTimeInterval:2 repeats:NO block:^(NSTimer *timer){
            [weakSelf connectControlWithDeadline:deadline completion:completion];
        }];
    }];
}
- (void)serviceDiagnosticRequest {
    // Explicit development opt-in. Reuse the app-owned serial connection;
    // a second QGA client would steal replies and interrupt guest setup.
    if(!self.diagnosticDirectory||self.diagnosticPending)return;
    NSString *request=[self.diagnosticDirectory stringByAppendingPathComponent:@"Request.json"];
    struct stat st;
    if(lstat(request.fileSystemRepresentation,&st)||!S_ISREG(st.st_mode)||st.st_uid!=getuid()||st.st_size>65536)return;
    NSData *data=[NSData dataWithContentsOfFile:request];
    NSDictionary *command=data?[NSJSONSerialization JSONObjectWithData:data options:0 error:nil]:nil;
    if(![command isKindOfClass:NSDictionary.class])return;
    NSString *diagnosticSession=self.runtimeDirectory.lastPathComponent;
    BOOL stale=!VIMDiagnosticRequestMatchesSession(command,diagnosticSession);
    // Framebuffer/emulator reports need no guest agent. Explicit process-only
    // inspection can also coexist with a provisioning child on the existing
    // multiplexed owner; it never stages files or changes that transaction.
    BOOL independent=[@[@"capture",@"capture-window",@"window-state",@"inspect-hardware",@"guest-processes",@"guest-process-sample",@"installer-log",@"cursor-state",@"network-details",@"configuration",@"performance-sample",@"display-state",@"display-fingerprint",@"display-buffer-count",@"display-acquire-async",@"pointer-workload",@"key-workload",@"fullscreen",@"performance-hud",@"passthrough-opengl-release-bql",@"opengl-pirq-f-pic",@"input",@"input-sequence",@"menu-state",@"sync-guest-clock",@"probe-windows-arch",@"windows-agent-state",@"virtiofs-stats",@"windows-exec",@"guest-exec",@"windows-stage-http",@"windows-query-events",@"windows-install-driver"] containsObject:command[@"Action"]?:@""];
    if(!stale&&!independent&&(self.guestPending||self.preparing||self.bootPolicyPending||self.clipboardPending))return;
    NSString *consumed=[self.diagnosticDirectory stringByAppendingPathComponent:@"Running.json"];
    if(rename(request.fileSystemRepresentation,consumed.fileSystemRepresentation))return;
    self.diagnosticPending=YES;
    NSString *output=[self.diagnosticDirectory stringByAppendingPathComponent:@"Result.json"];
    void (^finish)(NSDictionary *)=^(NSDictionary *result){
        NSMutableDictionary *reply=[result mutableCopy];
        reply[@"Session"]=diagnosticSession?:@"";
        if(command[@"RequestID"])reply[@"RequestID"]=command[@"RequestID"];
        [[NSJSONSerialization dataWithJSONObject:reply options:NSJSONWritingPrettyPrinted error:nil] writeToFile:output atomically:YES];
        unlink(consumed.fileSystemRepresentation);self.diagnosticPending=NO;
        // Resume provisioning deferred while this command owned the agent.
        // In particular, an explicit clipboard-on request must not wait for
        // the next minute-long status refresh after releasing that ownership.
        [self updateClipboardForBoot:self.usernameBoot];
    };
    if(stale){finish(@{@"Error":@"This diagnostic belongs to another or unknown VM session. No command was sent. Retry deliberately against the current session."});return;}
    if([command[@"Action"] isEqual:@"capture"]){
        BOOL occluded=![self.displayView isWindowVisiblyPresented];
        __block BOOL captureFinished=NO;
        void (^done)(NSData *)=^(NSData *png){
            if(captureFinished)return;
            captureFinished=YES;
            BOOL saved=png?[png writeToFile:[self.diagnosticDirectory stringByAppendingPathComponent:@"Frame.png"] atomically:YES]:NO;
            finish(@{@"Captured":@(saved),@"Occluded":@(occluded)});
        };
        if(occluded){
            [self.displayView captureNextOccludedFramePNG:done];
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW,(int64_t)(2*NSEC_PER_SEC)),dispatch_get_main_queue(),^{
                if(captureFinished)return;
                captureFinished=YES;
                [self.displayView retirePendingOccludedCapture];
                finish(@{@"Captured":@NO,@"Occluded":@YES,@"TimedOut":@YES});
            });
        } else {
            [self.displayView capturePNG:done];
        }
        return;
    }
    if([command[@"Action"] isEqual:@"capture-window"]){
        [self.displayView capturePNG:^(NSData *png){
            NSView *rootView=self.window.contentView.superview?:self.window.contentView;
            [rootView layoutSubtreeIfNeeded];
            NSBitmapImageRep *frameRep=[rootView bitmapImageRepForCachingDisplayInRect:rootView.bounds];
            [rootView cacheDisplayInRect:rootView.bounds toBitmapImageRep:frameRep];
            NSImage *guestImg=png?[[NSImage alloc] initWithData:png]:nil;
            NSRect targetRect=[self.displayView convertRect:self.displayView.bounds toView:rootView];
            NSBitmapImageRep *composite=[[NSBitmapImageRep alloc] initWithBitmapDataPlanes:NULL
                pixelsWide:frameRep.pixelsWide pixelsHigh:frameRep.pixelsHigh
                bitsPerSample:8 samplesPerPixel:4 hasAlpha:YES isPlanar:NO
                colorSpaceName:NSCalibratedRGBColorSpace bytesPerRow:0 bitsPerPixel:0];
            composite.size=rootView.bounds.size;
            [NSGraphicsContext saveGraphicsState];
            NSGraphicsContext *ctx=[NSGraphicsContext graphicsContextWithBitmapImageRep:composite];
            [NSGraphicsContext setCurrentContext:ctx];
            [frameRep drawInRect:rootView.bounds];
            if(guestImg)[guestImg drawInRect:targetRect fromRect:NSZeroRect operation:NSCompositingOperationCopy fraction:1.0];
            [ctx flushGraphics];
            [NSGraphicsContext restoreGraphicsState];
            NSData *outPng=[composite representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
            NSString *dest=command[@"OutputPath"];
            if(![dest isKindOfClass:NSString.class]||!dest.isAbsolutePath)
                dest=[self.diagnosticDirectory stringByAppendingPathComponent:@"Window.png"];
            BOOL saved=[outPng writeToFile:dest atomically:YES];
            finish(@{@"Captured":@(saved),@"Path":dest,@"Width":@(composite.pixelsWide),@"Height":@(composite.pixelsHigh)});
        }];return;
    }
    if([command[@"Action"] isEqual:@"window-state"]){
        if([command[@"Miniaturize"] isKindOfClass:NSNumber.class]) {
            if([command[@"Miniaturize"] boolValue])[self.window miniaturize:nil];
            else [self.window deminiaturize:nil];
            [self.displayView updateWindowVisibility];
            [self updateVMActivity];
        }
        if([command[@"Width"] isKindOfClass:NSNumber.class]&&[command[@"Height"] isKindOfClass:NSNumber.class]) {
            [self.window setContentSize:NSMakeSize([command[@"Width"] doubleValue],[command[@"Height"] doubleValue])];
        }
        if([command[@"SetPasteboard"] isKindOfClass:NSString.class]) {
            NSPasteboard *pb=NSPasteboard.generalPasteboard;
            [pb clearContents];
            [pb setString:command[@"SetPasteboard"] forType:NSPasteboardTypeString];
            [self.vmwareTools syncHostClipboardIfNeeded];
        }
        if([command[@"RequestGuestClipboard"] isEqual:@YES]) {
            [self.vmwareTools requestGuestClipboard];
        }
        NSDictionary *toolsDict=self.vmwareTools?@{
            @"Connected":@(self.vmwareTools.connected),
            @"SharedFolders":self.vmwareTools.sharedFolders?:@[],
            @"SharedFoldersEnabled":@(self.vmwareTools.sharedFoldersEnabled),
            @"ClipboardSyncEnabled":@(self.vmwareTools.clipboardSyncEnabled),
            @"AutoFitEnabled":@(self.vmwareTools.autoFitEnabled),
            @"HostRefreshHz":@(self.vmwareTools.hostRefreshHz),
            @"EffectiveVsyncHz":@(self.vmwareTools.effectiveVsyncHz),
            @"GuestScreenSize":NSStringFromSize(self.vmwareTools.guestScreenSize),
            @"GuestInfo":self.vmwareTools.guestInfo?:@{},
        }:@{};
        finish(@{
            @"Visible":@(self.displayView.isWindowVisiblyPresented),
            @"Miniaturized":@(self.window.miniaturized),
            @"GuestComputeActive":@(self.guestComputeActive),
            @"VMActivityHeld":@(self.vmActivity!=nil),
            @"PasteboardString":[NSPasteboard.generalPasteboard stringForType:NSPasteboardTypeString]?:@"",
            @"VMwareTools":toolsDict,
            @"Frame":self.displayView.frameDiagnostics?:@{},
            @"Performance":[self.displayView livePerformanceSnapshot]?:@{},
        });return;
    }
    if([command[@"Action"] isEqual:@"capture-presented"]){
        [self.displayView capturePresentedPNG:^(NSData *png){
            BOOL saved=[png writeToFile:[self.diagnosticDirectory stringByAppendingPathComponent:@"FramePresented.png"] atomically:YES];
            finish(@{@"Captured":@(saved),@"Frame":self.displayView.frameDiagnostics?:@{}});
        }];return;
    }
    if([command[@"Action"] isEqual:@"cursor-state"]){finish([self.displayView cursorDiagnostics]);return;}
    if([command[@"Action"] isEqual:@"display-fingerprint"]){
        if(![command[@"Enabled"] isKindOfClass:NSNumber.class]){finish(@{@"Error":@"Choose fingerprint measurement on or off."});return;}
        BOOL enabled=[command[@"Enabled"] boolValue];NSDictionary *observed=nil;
        if(!enabled)observed=self.displayView.frameDiagnostics;
        [self.displayView setFingerprintMeasurementEnabled:enabled];
        [self.displayView setFingerprintTraceEnabled:enabled];
        // Return the final observed generation/trace before disarming it.
        finish(@{@"Frame":observed?:self.displayView.frameDiagnostics,@"MeasurementEnabledAfter":@(enabled)});return;
    }
    if([command[@"Action"] isEqual:@"pointer-workload"]){
        __weak VIMSession *weakSelf=self;
        VIMResearchPointerWorkload(self.displayView,command,^BOOL{return weakSelf.task.running;},finish);return;
    }
    if([command[@"Action"] isEqual:@"key-workload"]){
        __weak VIMSession *weakSelf=self;
        VIMResearchKeyWorkload(self.displayView,command,^BOOL{return weakSelf.task.running;},finish);return;
    }
    if([command[@"Action"] isEqual:@"display-buffer-count"]){
        NSNumber *count=command[@"Count"];
        if(!self.machine.openGLResearchGuest || ![count isKindOfClass:NSNumber.class] ||
           (count.doubleValue!=2 && count.doubleValue!=3) ||
           ![self.displayView setPresentationDrawableCount:count.unsignedIntegerValue]){
            finish(@{@"Error":@"Choose a Metal swap-queue depth of 2 or 3 for a research Mac."});return;
        }
        finish(@{@"Frame":self.displayView.frameDiagnostics});return;
    }
    if([command[@"Action"] isEqual:@"display-acquire-async"]){
        if(!self.machine.openGLResearchGuest || ![command[@"Enabled"] isKindOfClass:NSNumber.class]){
            finish(@{@"Error":@"This presentation experiment requires a research Mac and Enabled boolean."});return;
        }
        self.displayView.asynchronousDrawableAcquisition=[command[@"Enabled"] boolValue];
        finish(@{@"Frame":self.displayView.frameDiagnostics});return;
    }
    if([@[@"passthrough-opengl-release-bql",@"opengl-pirq-f-pic"] containsObject:command[@"Action"]?:@""]){
        BOOL routing=[command[@"Action"] isEqual:@"opengl-pirq-f-pic"];
        NSNumber *enabled=command[routing?@"Route":@"Enabled"];
        if(!self.machine.openGLResearchGuest||(enabled&&![enabled isKindOfClass:NSNumber.class])){
            finish(@{@"Error":@"This diagnostic requires a research Mac and an optional Enabled boolean."});return;
        }
        if(routing&&enabled&&(enabled.doubleValue!=enabled.unsignedIntegerValue||enabled.unsignedIntegerValue>255)){
            finish(@{@"Error":@"Choose the exact original or masked routing byte (0–255)."});return;
        }
        NSArray *parents=@[@"/machine/peripheral-anon",@"/machine/unattached",@"/machine/peripheral"];
        __block NSUInteger remaining=parents.count;
        NSMutableArray *matches=[NSMutableArray array];
        for(NSString *parent in parents)[self.control execute:@"qom-list" arguments:@{@"path":parent} completion:^(id objects,NSError *error){
            dispatch_async(dispatch_get_main_queue(),^{
                if(!error&&[objects isKindOfClass:NSArray.class])for(NSDictionary *entry in objects)
                    if([entry[@"type"] isEqual:routing?@"child<ICH9-LPC>":@"child<vmware-svga>"]&&[entry[@"name"] isKindOfClass:NSString.class])
                        [matches addObject:[parent stringByAppendingPathComponent:entry[@"name"]]];
                if(--remaining)return;
                if(matches.count!=1){finish(@{@"Error":@"A unique research hardware device was not found."});return;}
                NSMutableDictionary *args=[@{@"path":matches.firstObject,@"property":routing?@"x-pirq-f-pic-route":@"x-passthrough-opengl-release-bql"} mutableCopy];
                if(enabled)args[@"value"]=routing?enabled:@([enabled boolValue]);
                [self.control execute:enabled?@"qom-set":@"qom-get" arguments:args completion:^(id value,NSError *failure){
                    finish(failure?@{@"Error":failure.localizedDescription}:@{routing?@"Route":@"Enabled":enabled?(routing?enabled:@([enabled boolValue])):value?:@NO});
                }];
            });
        }];
        return;
    }
    if([command[@"Action"] isEqual:@"fullscreen"]) {
        if(![command[@"Enabled"] isKindOfClass:NSNumber.class]){finish(@{@"Error":@"Choose fullscreen on or off."});return;}
        BOOL desired=[command[@"Enabled"] boolValue];
        if(((self.window.styleMask&NSWindowStyleMaskFullScreen)!=0)==desired) {
            finish(@{@"Changed":@NO,@"FullScreen":@(desired),@"Frame":self.displayView.frameDiagnostics?:@{}});return;
        }
        if(VIMLaunchedInBackground()){finish(@{@"Error":@"Fullscreen transition is disabled in --background mode."});return;}
        __block BOOL ended=NO;__block id observer=nil;
        __weak VIMSession *weakSelf=self;
        void (^complete)(BOOL)=^(BOOL notified){
            if(ended)return;ended=YES;
            if(observer){[NSNotificationCenter.defaultCenter removeObserver:observer];observer=nil;}
            VIMSession *session=weakSelf;
            BOOL actual=(session.window.styleMask&NSWindowStyleMaskFullScreen)!=0;
            if(!notified||actual!=desired){finish(@{@"Error":@"The fullscreen window transition did not finish.",@"FullScreen":@(actual)});return;}
            finish(@{@"Changed":@YES,@"FullScreen":@(actual),@"Frame":session.displayView.frameDiagnostics?:@{}});
        };
        observer=[NSNotificationCenter.defaultCenter addObserverForName:desired?NSWindowDidEnterFullScreenNotification:NSWindowDidExitFullScreenNotification
            object:self.window queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification *note){
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW,200*NSEC_PER_MSEC),dispatch_get_main_queue(),^{complete(YES);});
            }];
        [NSApp activateIgnoringOtherApps:YES];[self.window makeKeyAndOrderFront:nil];
        // The real View menu targets this exact AppKit action. No alternate
        // emulator/display path, synthetic host input or window geometry hack.
        [self.window toggleFullScreen:nil];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW,8*NSEC_PER_SEC),dispatch_get_main_queue(),^{complete(NO);});return;
    }
    if([command[@"Action"] isEqual:@"performance-sample"]) {
        if(!self.task.running){finish(@{@"Error":@"VM is not running."});return;}
        uint64_t cpuNanos=0,footprint=0;
        BOOL sampled=VIMSampleProcessTreeCPUAndFootprint(self.task.processIdentifier,&cpuNanos,&footprint);
        finish(@{@"QemuPID":@(self.task.processIdentifier),
                 @"HostTreeSampled":@(sampled),@"HostTreeCPUNanos":@(cpuNanos),@"HostTreeFootprintBytes":@(footprint),
                 @"ConfiguredMiB":self.machine.configuration[@"MemoryMiB"]?:@0,
                 @"VCPUs":self.machine.configuration[@"CPUCount"]?:@0,
                 @"AgentConnected":@(self.windowsAgent.isConnected),
                 @"Visible":@((self.window.occlusionState&NSWindowOcclusionStateVisible)!=0),
                 @"Frame":[self.displayView livePerformanceSnapshot]?:@{}});
        return;
    }
    if([command[@"Action"] isEqual:@"display-state"]) {
        NSMenu *view=VIMMenuItem(NSApp.mainMenu, @"vim.view").submenu;[view update];
        NSMenu *menu=VIMMenuItem(view, @"vim.resolution").submenu;[menu update];
        NSMutableArray *items=[NSMutableArray new];
        for(NSMenuItem *item in menu.itemArray)if(item.target==self&&item.action==@selector(changeRetinaMode:))
            [items addObject:@{@"Title":item.title,@"Selected":@(item.state==NSControlStateValueOn),@"Enabled":@(item.enabled)}];
        finish(@{@"Mode":self.displayMode?:@"",@"Pending":@(self.displayModePending),@"FullScreen":@((self.window.styleMask&NSWindowStyleMaskFullScreen)!=0),@"Frame":self.displayView.frameDiagnostics?:@{},
            @"PowerObserver":@{@"Connected":@(self.powerBridge.connected),@"Transport":self.powerBridge.diagnosticState?:@{}},
            @"LastVerifiedSelection":self.observedDisplayMode?:@{},@"MenuItems":items});return;
    }
    if([command[@"Action"] isEqual:@"display-mode"]) {
        if(!self.task.running){finish(@{@"Error":@"Start the virtual Mac before qualifying its display."});return;}
        [self applyDisplayMode:command[@"Mode"] completion:^(NSDictionary *observed,NSError *error){
            finish(error?@{@"Error":error.localizedDescription}:@{@"Applied":@YES,@"Mode":self.displayMode,@"Observed":observed?:@{}});
        }];return;
    }
    if([command[@"Action"] isEqual:@"refresh-rate"]) {
        NSString *rate=[command[@"Rate"] isKindOfClass:NSString.class]?command[@"Rate"]:nil;
        if(rate.length) {
            NSError *error=nil;
            if(![self.machine saveSettings:@{@"DisplayRefreshRate":rate} error:&error]) {
                finish(@{@"Error":error.localizedDescription});return;
            }
            [VIMSession displayRefreshPreferencesChangedForMachine:self.machine];
        }
        finish(@{@"Preference":self.displayRefreshRate,@"ActiveHz":@(self.activeRefreshRateHz),
                 @"RequestedMHz":@(self.lastRequestedRefreshMHz)});return;
    }
    if([command[@"Action"] isEqual:@"network-details"]) {
        NSMutableDictionary *details=[[VIMSession networkDetailsForMachine:self.machine] mutableCopy];
        NSMutableArray *items=[NSMutableArray new];for(NSMenuItem *item in [self deviceMenuForKind:@"Network"].itemArray)if(!item.separatorItem)[items addObject:item.title];
        details[@"MenuItems"]=items;finish(details);return;
    }
    if([command[@"Action"] isEqual:@"configuration"]) {
        NSString *pane=command[@"Pane"];
        if(![@[@"General",@"Graphics",@"Network",@"Sound",@"Security",@"File Sharing",@"Remote Login",@"Clipboard"] containsObject:pane]){finish(@{@"Error":@"Choose a supported configuration pane."});return;}
        [VIMMachineSettings showForMachine:self.machine section:[@[@"File Sharing",@"Remote Login",@"Clipboard"] containsObject:pane]?@"Sharing":([pane isEqual:@"General"]?@"General":@"Hardware") category:pane window:self.window];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW,200*NSEC_PER_MSEC),dispatch_get_main_queue(),^{
            NSError *error=nil;BOOL saved=[VIMMachineSettings captureForMachine:self.machine toURL:[NSURL fileURLWithPath:[self.diagnosticDirectory stringByAppendingPathComponent:@"Configuration.png"]] error:&error];
            finish(error?@{@"Error":error.localizedDescription}:@{@"Captured":@(saved)});
        });return;
    }
    if([command[@"Action"] isEqual:@"usb-devices"]) {finish(@{@"Devices":VIMHostUSBDevices(),@"Attached":self.usbAttached?:@{}});return;}
    if([command[@"Action"] isEqual:@"menu-state"]) {
        if([command[@"Context"] isEqual:@"library"])[(id)NSApp.delegate showLibrary:nil];
        else if([command[@"Context"] isEqual:@"about"]) {
            [(id)NSApp.delegate showAbout:nil];
            if([NSApp.keyWindow isKindOfClass:NSPanel.class])self.diagnosticAboutWindow=NSApp.keyWindow;
        } else if([command[@"Context"] isEqual:@"guest"]) {
            [self.diagnosticAboutWindow performClose:nil];self.diagnosticAboutWindow=nil;
            if(!VIMLaunchedInBackground()) {
                [NSApp activateIgnoringOtherApps:YES];
                [self.window makeKeyAndOrderFront:nil];
            }
        }
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW,300*NSEC_PER_MSEC),dispatch_get_main_queue(),^{
            NSMutableDictionary *state=[NSMutableDictionary new];
            for(NSString *name in @[@"File",@"Actions",@"Devices"]) {
                NSMenuItem *root=VIMMenuItem(NSApp.mainMenu, [@"vim." stringByAppendingString:name.lowercaseString]);[root.submenu update];
                NSMutableArray *items=[NSMutableArray new];
                for(NSMenuItem *item in root.submenu.itemArray)if(!item.separatorItem)[items addObject:@{@"Title":item.title,@"Enabled":@(item.enabled)}];
                state[name]=@{@"Present":@(root!=nil),@"Hidden":@(root.hidden),@"Items":items};
            }
            finish(state);
        });return;
    }
    if([command[@"Action"] isEqual:@"usb-storage-access"]) {
        NSDictionary *selected=nil;
        for(NSDictionary *device in VIMHostUSBDevices())if([device[@"LocationID"] isEqual:command[@"LocationID"]])selected=device;
        if(!selected){finish(@{@"Error":@"The requested physical USB device is not connected."});return;}
        NSMutableArray *protected=[NSMutableArray new];for(VIMSession *session in sessions.allValues)if(session.machine.URL)[protected addObject:session.machine.URL];
        VIMHostRequestUSBStorageAccess(selected,protected,^(NSError *error){finish(error?@{@"Error":error.localizedDescription}:@{@"PreflightCompleted":@YES,@"CaptureVerified":@NO});});return;
    }
    if([command[@"Action"] isEqual:@"usb-interface-policy"]) {
        NSDictionary *selected=nil;
        for(NSDictionary *device in VIMHostUSBDevices())if([device[@"LocationID"] isEqual:command[@"LocationID"]])selected=device;
        if(!selected){finish(@{@"Error":@"The requested physical USB device is not connected."});return;}
        [self ensureUSBClient];
        [self.usbClient checkStorageInterface:selected inUserSession:[command[@"UserSession"] isEqual:@YES] completion:^(NSDictionary *result,NSError *error){
            finish(error?@{@"Error":error.localizedDescription}:result);
        }];return;
    }
    if([command[@"Action"] isEqual:@"usb-connect"]||[command[@"Action"] isEqual:@"usb-disconnect"]) {
        if(!self.task.running||self.usbOperationPending){finish(@{@"Error":@"USB is not ready for another operation."});return;}
        NSDictionary *selected=nil;
        for(NSDictionary *device in VIMHostUSBDevices())if([device[@"LocationID"] isEqual:command[@"LocationID"]])selected=device;
        if(!selected){finish(@{@"Error":@"The requested physical USB device is not connected."});return;}
        [self ensureUSBClient];
        NSString *identifier=selected[@"Identifier"];self.usbOperationPending=YES;
        void (^done)(NSError *)=^(NSError *error){self.usbOperationPending=NO;if(!error){
            if([command[@"Action"] isEqual:@"usb-disconnect"]){[self.usbAttached removeObjectForKey:identifier];[self.usbAttachedDevices removeObjectForKey:identifier];}
            else {
                if(!self.usbAttached)self.usbAttached=[NSMutableDictionary new];
                if(!self.usbAttachedDevices)self.usbAttachedDevices=[NSMutableDictionary new];
                self.usbAttached[identifier]=selected[@"Name"];
                self.usbAttachedDevices[identifier]=selected;
            }
        }finish(error?@{@"Error":error.localizedDescription}:@{@"Attached":self.usbAttached?:@{}});};
        if([command[@"Action"] isEqual:@"usb-disconnect"]){[self.usbClient disconnectDevice:identifier control:self.control completion:done];return;}
        [self ensureUSBClient];
        [self.usbClient verifyGuestRunningWithControl:self.control completion:^(NSError *runError){
            if(runError){done(runError);return;}
            NSMutableArray *protected=[NSMutableArray arrayWithObject:NSBundle.mainBundle.bundleURL];
            [protected addObjectsFromArray:VIMLibraryLocation.configuredURLs];
            for(VIMSession *session in sessions.allValues)if(session.machine.URL)[protected addObject:session.machine.URL];
            NSError *error=nil;NSDictionary *storage=VIMHostUSBStorageInfo(selected,protected,&error);
            if(!storage||[storage[@"Protected"] boolValue]){done(error?:VIMSessionError(@"The selected USB device contains the app or a virtual Mac library."));return;}
            void (^connect)(void)=^{[self.usbClient prepareWithCompletion:^(NSError *failure){if(failure){done(failure);return;}
                [self.usbClient connectDevice:selected processID:self.task.processIdentifier directory:self.runtimeDirectory control:self.control completion:done];
            }];};
            BOOL mounted=[storage[@"MountedVolumes"] count]>0;
            if(mounted&&![command[@"Unmount"] isEqual:@YES]){done(VIMSessionError(@"Explicit normal-unmount confirmation is required."));return;}
            VIMHostRequestUSBStorageAccess(selected,protected,^(NSError *failure){
                if(failure){done(failure);return;}
                if(!self.task.running){done(VIMSessionError(@"This virtual Mac has stopped."));return;}
                [self.usbClient verifyGuestRunningWithControl:self.control completion:^(NSError *stillRunningError){
                    if(stillRunningError){done(stillRunningError);return;}
                    // Developer harness can confirm only normal unmount, never force.
                    if(mounted)VIMHostReleaseUSBDisks(selected,protected,NO,^(NSError *error){if(error)done(error);else connect();});
                    else connect();
                }];
            });
        }];return;
    }
    if([command[@"Action"] isEqual:@"insert-disc"]) {
        NSString *path=command[@"Path"];
        if(![path isKindOfClass:NSString.class]||(path.length&&!path.isAbsolutePath)){finish(@{@"Error":@"Choose an absolute disc-image path, or an empty path to eject."});return;}
        NSNumber *slot=command[@"Slot"]?:@0;
        if(![slot isKindOfClass:NSNumber.class]||slot.doubleValue!=slot.unsignedIntegerValue||slot.unsignedIntegerValue>=VIMImageSlotCount){finish(@{@"Error":@"Choose an image drive from0 to3."});return;}
        [VIMSession insertImage:path slot:slot.unsignedIntegerValue machine:self.machine completion:^(NSError *error){
            if(error){finish(@{@"Error":error.localizedDescription});return;}
            NSMutableArray *images=[NSMutableArray new];
            for(NSDictionary *image in [VIMSession connectedImagesForMachine:self.machine]) {
                NSMenuItem *item=[[NSMenuItem alloc] initWithTitle:VIMLocalized(@"ui.disconnect", @"Disconnect") action:@selector(ejectOpticalMedia:) keyEquivalent:@""];item.representedObject=image[@"Slot"];
                NSMutableDictionary *entry=[image mutableCopy];entry[@"CanDisconnect"]=@([self validateMenuItem:item]);[images addObject:entry];
            }
            finish(@{@"Inserted":@(path.length>0),@"Images":images,@"MediaChangePending":@(self.mediaChangePending)});
        }];return;
    }
    if([command[@"Action"] isEqual:@"performance-hud"]) {
        if(!VIMPerformanceHUDEnabled()){finish(@{@"Error":@"Performance HUD is turned off (VIMEnablePerformanceHUD)."});return;}
        [self togglePerformanceHUD:nil];
        finish(@{@"Shown":@(self.performancePopover.shown),
                 @"Snapshot":[self.displayView livePerformanceSnapshot],
                 @"DisplayText":self.perfDisplayLabel.stringValue?:@"",
                 @"GPUText":self.perfGPULabel.stringValue?:@"",
                 @"CPUText":self.perfCPULabel.stringValue?:@""});return;
    }
    if([command[@"Action"] isEqual:@"shutdown-vm"]) {
        if(self.preparing||self.preparationRequested){finish(@{@"Error":@"Wait for guest setup to finish before shutting down."});return;}
        [self shutdown:self];finish(@{@"Requested":@(self.shutdownRequested)});return;
    }
    if([command[@"Action"] isEqual:@"resume-setup"]) {
        if(!self.machine.preMetalGuest||!self.task.running||self.guestPending||self.preparing||self.preparationRequested){
            finish(@{@"Error":@"This Mac is not ready to resume its saved setup."});return;
        }
        // Explicit diagnostic request, same production coordinator and Keychain
        // input path. Never accept a password in the diagnostic request files.
        self.developmentSetupDeferred=NO;
        [self.openGLSetup requestInstallerResume];
        finish(@{@"Requested":@YES});[self checkGraphicsSetup:self];return;
    }
    if([command[@"Action"] isEqual:@"force-stop-vm"]) {
        if(!VIMSkipsDevelopmentPowerConfirmation()){finish(@{@"Error":@"Force-stop diagnostics require VIMSkipPowerConfirmation or --development-no-power-confirmation."});return;}
        [self forceStop:nil];finish(@{@"Requested":@YES});return;
    }
    if([command[@"Action"] isEqual:@"status-probe"]) {
        // Time the exact read-only production status path without creating a
        // second guest-agent connection or triggering installation/repair.
        double started=NSProcessInfo.processInfo.systemUptime;
        [self.guestAgent connectWithCompletion:^(NSError *error){
            if(error){finish(@{@"Error":error.localizedDescription});return;}
            [self.guestAgent collectStatusWithTool:self.guestStatusTool completion:^(NSDictionary *report,NSError *failure){
                finish(failure?@{@"Error":failure.localizedDescription}:@{@"Report":report,
                    @"Seconds":@(NSProcessInfo.processInfo.systemUptime-started)});
            }];
        }];return;
    }
    if([command[@"Action"] isEqual:@"installer-log"]) {
        // Recovery may lack the privileged installed-system status probe.
        // Read the current tail through the same serialized owner. Verbose
        // PackageKit logs can exceed the agent's bounded JSON response when
        // captured in full; an oversized diagnostic must not drop control.
        [self.guestAgent connectWithCompletion:^(NSError *error){
            if(error){finish(@{@"Error":error.localizedDescription});return;}
            [self.guestAgent runExecutable:@"/usr/bin/tail" arguments:@[@"-c",@"49152",@"/var/log/install.log"] timeout:30 completion:^(NSDictionary *result,NSError *failure){
                if(failure){finish(@{@"Error":failure.localizedDescription});return;}
                NSData *bytes=result[@"stdout"]?:NSData.data;
                // The byte-bounded tail can begin within a UTF-8 character.
                const uint8_t *start=bytes.bytes;NSUInteger skip=0;
                while(skip<bytes.length&&skip<3&&(start[skip]&0xc0)==0x80)++skip;
                if(skip)bytes=[bytes subdataWithRange:NSMakeRange(skip,bytes.length-skip)];
                NSString *text=[[NSString alloc] initWithData:bytes encoding:NSUTF8StringEncoding]?:
                    [[NSString alloc] initWithData:bytes encoding:NSISOLatin1StringEncoding];
                NSString *detail=[[NSString alloc] initWithData:result[@"stderr"]?:NSData.data encoding:NSUTF8StringEncoding];
                finish(@{@"Log":text?:@"",@"Stderr":detail?:@"",@"ExitCode":result[@"exitcode"]?:@-1});
            }];
        }];return;
    }
    if([command[@"Action"] isEqual:@"open-guest-preferences"]) {
        [self.guestAgent connectWithCompletion:^(NSError *error){
            if(error){finish(@{@"Error":error.localizedDescription});return;}
            [self.guestAgent openPreferencesPane:command[@"Pane"] completion:^(NSError *failure){
                finish(failure?@{@"Error":failure.localizedDescription}:@{@"Opened":@YES});
            }];
        }];return;
    }
    if([command[@"Action"] isEqual:@"trace-usb"]) {
        // Metadata-only, bounded, on the existing production QMP owner.
        // This never turns on usbredir's payload/hex-dump logging.
        BOOL enabled=[command[@"Enabled"] boolValue];
        NSArray *events=@[@"usb_xhci_xfer_*",@"usb_xhci_ep_*",@"usb_xhci_irq_*"];
        __block NSError *failure=nil;
        for(NSString *event in events)[self.control execute:@"trace-event-set-state" arguments:@{@"name":event,@"enable":@(enabled)} completion:^(id result,NSError *error){
            if(error&&!failure)failure=error;
            if([event isEqual:events.lastObject]) {
                if(failure){finish(@{@"Error":failure.localizedDescription});return;}
                // QMP dynamic state alone does not enable the log backend's
                // LOG_TRACE mask. Fixed HMP command; no client-supplied text.
                NSString *log=enabled?@"log trace:usb_xhci_xfer_*,trace:usb_xhci_ep_*,trace:usb_xhci_irq_*":@"log none";
                [self.control execute:@"human-monitor-command" arguments:@{@"command-line":log} completion:^(id output,NSError *error){
                    finish(error?@{@"Error":error.localizedDescription}:@{@"Enabled":@(enabled),@"AutomaticStopSeconds":@15});
                }];
            }
        }];
        if(enabled)dispatch_after(dispatch_time(DISPATCH_TIME_NOW,15*NSEC_PER_SEC),dispatch_get_main_queue(),^{
            [self.control execute:@"human-monitor-command" arguments:@{@"command-line":@"log none"} completion:^(id result,NSError *error){}];
            for(NSString *event in events)[self.control execute:@"trace-event-set-state" arguments:@{@"name":event,@"enable":@NO} completion:^(id result,NSError *error){}];
        });
        return;
    }
    if([command[@"Action"] isEqual:@"trace-sound"]||[command[@"Action"] isEqual:@"trace-sound-mix"]||[command[@"Action"] isEqual:@"trace-audio-gaps"]) {
        // Development diagnostics use the existing serialized control channel.
        // Exclude per-buffer logging: tracing must not itself stall the audio.
        BOOL enabled=[command[@"Enabled"] boolValue];
        if([command[@"Action"] isEqual:@"trace-audio-gaps"]) {
            // Exceptional gaps plus one continuity summary per second. FIFO
            // clock adjustment can run every backend callback: leave that
            // trace off, especially with the session log on external storage.
            NSArray *events=@[@"audio_sdl_underrun",@"audio_timer_delayed",@"hda_audio_overrun",@"audio_sdl_continuity"];
            NSUInteger epoch=++self.audioTraceEpoch;
            __block NSError *failure=nil;
            for(NSString *event in events)[self.control execute:@"trace-event-set-state" arguments:@{@"name":event,@"enable":@(enabled)} completion:^(id result,NSError *error){
                if(error&&!failure)failure=error;
                if([event isEqual:events.lastObject])finish(failure?@{@"Error":failure.localizedDescription}:@{@"Enabled":@(enabled),@"AutomaticStopSeconds":@15});
            }];
            if(enabled)dispatch_after(dispatch_time(DISPATCH_TIME_NOW,15*NSEC_PER_SEC),dispatch_get_main_queue(),^{
                if(self.audioTraceEpoch!=epoch||!self.task.running)return;
                for(NSString *event in events)[self.control execute:@"trace-event-set-state" arguments:@{@"name":event,@"enable":@NO} completion:^(id result,NSError *error){}];
            });
            return;
        }
        [self.control execute:@"trace-event-set-state"
            arguments:@{@"name":[command[@"Action"] isEqual:@"trace-sound-mix"]?@"audio_sw_write":@"virtio_snd_handle_code",@"enable":@(enabled)}
            completion:^(id result,NSError *error){
                finish(error?@{@"Error":error.localizedDescription}:@{@"Enabled":@(enabled)});
            }];return;
    }
    if([command[@"Action"] isEqual:@"network-link"]) {
        // Explicit diagnostics only. Isolate device link negotiation without
        // rewriting the guest's DHCP, DNS or user network preferences.
        BOOL enabled=[command[@"Enabled"] isEqual:@YES];
        [VIMSession setNetworkConnected:enabled machine:self.machine completion:^(NSError *error){finish(error?@{@"Error":error.localizedDescription}:@{@"Enabled":@(enabled)});}];return;
    }
    if([@[@"guest-processes",@"guest-process-sample"] containsObject:command[@"Action"]?:@""]) {
        // Explicit read-only development diagnostics while native setup owns
        // a long-running child. Reuse the SAME multiplexed agent owner; no
        // staging, account mutation, input data or second socket is admitted.
        BOOL sample=[command[@"Action"] isEqual:@"guest-process-sample"];
        NSNumber *pid=command[@"PID"];
        if(sample&&(![pid isKindOfClass:NSNumber.class]||pid.longLongValue<2||pid.longLongValue>INT_MAX)){
            finish(@{@"Error":@"Choose a guest process identifier greater than one."});return;
        }
        // Tiger's native ps implements neither etime nor comm. With -c,
        // command is the executable name only; it never includes argv.
        NSArray *processes=[self.machine.guest isEqual:@"tiger"]?
            @[@"-axc",@"-o",@"pid,ppid,state,time,command"]:@[@"-axo",@"pid,ppid,state,etime,time,comm"];
        NSArray *arguments=sample?@[pid.stringValue,@"1",@"-file",@"/dev/stdout"]:processes;
        [self.guestAgent connectWithCompletion:^(NSError *failure){
            if(failure){finish(@{@"Error":failure.localizedDescription});return;}
            [self.guestAgent runExecutable:sample?@"/usr/bin/sample":@"/bin/ps" arguments:arguments timeout:0
                completion:^(NSDictionary *reply,NSError *error){
                    if(error){finish(@{@"Error":error.localizedDescription});return;}
                    NSString *text=[[NSString alloc] initWithData:reply[@"stdout"]?:NSData.data encoding:NSUTF8StringEncoding];
                    NSString *detail=[[NSString alloc] initWithData:reply[@"stderr"]?:NSData.data encoding:NSUTF8StringEncoding];
                    finish(@{@"ExitCode":reply[@"exitcode"]?:@(-1),@"Stdout":text?:@"",@"Stderr":detail?:@""});
                }];
        }];return;
    }
    if([command[@"Action"] isEqual:@"inspect-hardware"]) {
        if([@[@"memory-map",@"devices"] containsObject:command[@"Component"]?:@""]) {
            [self.control execute:@"human-monitor-command" arguments:@{@"command-line":[command[@"Component"] isEqual:@"devices"]?@"info qtree":@"info mtree -f"}
                completion:^(id result,NSError *error){finish(error?@{@"Error":error.localizedDescription}:@{@"Report":result?:@""});}];return;
        }
        // Whitelisted read-only QMP reports through the production owner.
        // Available before the guest agent/OS boots; never opens another socket.
        if([@[@"physical-memory",@"kernel-memory"] containsObject:command[@"Component"]?:@""]) {
            BOOL kernel=[command[@"Component"] isEqual:@"kernel-memory"];
            NSNumber *address=command[@"Address"],*words=command[@"Words"];
            uint64_t ram=[self.machine.configuration[@"MemoryMiB"] unsignedLongLongValue]<<20;
            if(![address isKindOfClass:NSNumber.class]||![words isKindOfClass:NSNumber.class]||
               words.longLongValue<1||words.unsignedLongLongValue>64||
               (kernel?(address.unsignedLongLongValue<UINT64_C(0xffffff8000000000)||
                        address.unsignedLongLongValue>UINT64_MAX-words.unsignedLongLongValue*8):
                       (address.longLongValue<0||address.unsignedLongLongValue>ram-words.unsignedLongLongValue*8))) {
                finish(@{@"Error":@"Choose 1–64 words within this virtual Mac’s RAM or its identified x86 kernel mapping."});return;
            }
            NSString *read=[NSString stringWithFormat:@"%@ /%llugx 0x%llx",kernel?@"x":@"xp",words.unsignedLongLongValue,address.unsignedLongLongValue];
            [self.control execute:@"human-monitor-command" arguments:@{@"command-line":read} completion:^(id result,NSError *error){
                finish(error?@{@"Error":error.localizedDescription}:@{@"Report":result?:@""});
            }];return;
        }
        if([@[@"phy",@"link-history"] containsObject:command[@"Component"]?:@""]) {
            [self.control execute:@"qom-get" arguments:@{@"path":@"/machine/peripheral/ethernet",@"property":[command[@"Component"] isEqual:@"phy"]?@"x-phy-state":@"x-link-history"}
                completion:^(id result,NSError *error){finish(error?@{@"Error":error.localizedDescription}:@{@"Report":result?:@""});}];return;
        }
        if([command[@"Component"] isEqual:@"registers"]) {
            [self.control execute:@"human-monitor-command" arguments:@{@"command-line":@"info registers -a"} completion:^(id result,NSError *error){
                finish(error?@{@"Error":error.localizedDescription}:@{@"Report":result?:@""});
            }];return;
        }
        if([command[@"Component"] isEqual:@"serial"]) {
            // Explicit metadata-only UART inspection. Do not read RBR/FIFOs,
            // IIR, LSR or MSR: those reads consume data or clear status. These
            // three configuration registers are non-destructive even if DLAB
            // is set (IER then aliases the divisor's high configuration byte).
            NSArray *ports=@[@0x3f9,@0x3fb,@0x3fc,@0x2f9,@0x2fb,@0x2fc];
            NSMutableArray *values=[NSMutableArray array];
            __block void (^next)(NSUInteger);
            next=^(NSUInteger index){
                if(index==ports.count){finish(@{@"Registers":values});next=nil;return;}
                NSNumber *port=ports[index];
                NSString *read=[NSString stringWithFormat:@"i /b 0x%lx",port.unsignedLongValue];
                [self.control execute:@"human-monitor-command" arguments:@{@"command-line":read} completion:^(id result,NSError *error){
                    if(error){finish(@{@"Error":error.localizedDescription});next=nil;return;}
                    [values addObject:@{@"Port":port,@"Report":result?:@""}];next(index+1);
                }];
            };next(0);return;
        }
        NSString *report=@{@"cpu":@"query-cpus-fast",@"pci":@"query-pci",@"media":@"query-block",@"network":@"x-query-network",@"interrupts":@"x-query-interrupt-controllers",@"tpm":@"query-tpm"}[command[@"Component"]?:@""];
        if(!report){finish(@{@"Error":@"Choose cpu, pci, media, network, interrupts, tpm, registers, serial, phy, or link-history."});return;}
        [self.control execute:report arguments:@{}
            completion:^(id result,NSError *error){finish(error?@{@"Error":error.localizedDescription}:@{@"Report":result?:@""});}];return;
    }
    if([command[@"Action"] isEqual:@"input"]) {
        NSArray *events=command[@"Events"];
        if(!self.task.running||!self.displayView.inputHandler||![events isKindOfClass:NSArray.class]||!events.count||events.count>64) {
            finish(@{@"Error":@"The guest is not ready for this input batch."});return;
        }
        for(id event in events)if(![event isKindOfClass:NSDictionary.class]||
            ![@[@"abs",@"btn",@"key"] containsObject:event[@"type"]]||![event[@"data"] isKindOfClass:NSDictionary.class]) {
            finish(@{@"Error":@"Invalid guest input event."});return;
        }
        self.displayView.inputHandler(events);[self.inputCoalescer flushNow];finish(@{@"Queued":@YES});return;
    }
    if([command[@"Action"] isEqual:@"input-sequence"]) {
        NSArray *steps=command[@"Steps"];
        if(!self.task.running||!self.displayView.inputHandler||![steps isKindOfClass:NSArray.class]||!steps.count||steps.count>256) {
            finish(@{@"Error":@"The guest is not ready for this input sequence."});return;
        }
        NSMutableArray<NSDictionary *> *validated=[NSMutableArray arrayWithCapacity:steps.count];
        double totalDelayMs=0;
        BOOL hasPointerEvent=NO;
        for(id rawStep in steps) {
            if(![rawStep isKindOfClass:NSDictionary.class]){finish(@{@"Error":@"Invalid input sequence step."});return;}
            NSArray *events=rawStep[@"Events"];
            if(![events isKindOfClass:NSArray.class]||!events.count||events.count>16){finish(@{@"Error":@"Invalid input sequence step events."});return;}
            for(id event in events) {
                if(![event isKindOfClass:NSDictionary.class]||![@[@"abs",@"btn",@"key"] containsObject:event[@"type"]]||![event[@"data"] isKindOfClass:NSDictionary.class]) {
                    finish(@{@"Error":@"Invalid guest input event."});return;
                }
                if([event[@"type"] isEqual:@"abs"]||[event[@"type"] isEqual:@"btn"])hasPointerEvent=YES;
            }
            double delayMs=0;
            id rawDelay=rawStep[@"DelayMs"];
            if(rawDelay) {
                if(![rawDelay isKindOfClass:NSNumber.class]){finish(@{@"Error":@"Invalid step delay."});return;}
                delayMs=[rawDelay doubleValue];
                if(!(delayMs>=0&&delayMs<=1000)){finish(@{@"Error":@"Step delay must be between 0 and 1000 ms."});return;}
            }
            totalDelayMs+=delayMs;
            if(totalDelayMs>15000){finish(@{@"Error":@"Input sequence total delay exceeds 15000 ms."});return;}
            [validated addObject:@{@"Events":events,@"DelayMs":@(delayMs)}];
        }
        if([command[@"Focus"] boolValue]&&!VIMLaunchedInBackground()) {
            [NSApp activateIgnoringOtherApps:YES];
            [self.window makeKeyAndOrderFront:nil];
            [self.window makeFirstResponder:self.displayView];
        }
        __weak VIMSession *weakSelf=self;
        NSMutableSet<NSString *> *heldKeys=[NSMutableSet set];
        NSMutableSet<NSString *> *heldButtons=[NSMutableSet set];
        __block void (^runStep)(NSUInteger)=nil;
        __block BOOL completed=NO;
        void (^releaseHeld)(VIMMetalView *)=^(VIMMetalView *view){
            if(!view.inputHandler||(!heldKeys.count&&!heldButtons.count))return;
            NSMutableArray *cleanup=[NSMutableArray array];
            for(NSString *code in heldKeys)[cleanup addObject:@{@"type":@"key",@"data":@{@"down":@NO,@"key":@{@"type":@"qcode",@"data":code}}}];
            for(NSString *btn in heldButtons)[cleanup addObject:@{@"type":@"btn",@"data":@{@"button":btn,@"down":@NO}}];
            [heldKeys removeAllObjects];[heldButtons removeAllObjects];
            if(cleanup.count){view.inputHandler(cleanup);[weakSelf.inputCoalescer flushNow];}
        };
        void (^execOne)(NSUInteger)=^(NSUInteger index){
            if(completed)return;
            VIMSession *session=weakSelf;
            void (^handler)(NSArray *)=session.displayView.inputHandler;
            if(!session||!session.task.running||!handler) {
                completed=YES;
                if(session&&session.displayView)releaseHeld(session.displayView);
                runStep=nil;
                finish(@{@"Error":@"The guest stopped accepting input mid-sequence."});
                return;
            }
            NSArray *events=validated[index][@"Events"];
            for(NSDictionary *ev in events) {
                NSString *type=ev[@"type"]; NSDictionary *data=ev[@"data"];
                if([type isEqual:@"key"]) {
                    NSString *qc=data[@"key"][@"data"];
                    if([qc isKindOfClass:NSString.class]) {
                        if([data[@"down"] boolValue])[heldKeys addObject:qc]; else [heldKeys removeObject:qc];
                    }
                } else if([type isEqual:@"btn"]) {
                    NSString *btn=data[@"button"];
                    if([btn isKindOfClass:NSString.class]) {
                        if([data[@"down"] boolValue])[heldButtons addObject:btn]; else [heldButtons removeObject:btn];
                    }
                }
            }
            handler(events);
            [session.inputCoalescer flushNow];
            if(index+1>=validated.count) {
                completed=YES;
                runStep=nil;
                finish(@{@"Executed":@(validated.count)});
                return;
            }
            runStep(index+1);
        };
        runStep=^(NSUInteger index){
            if(completed)return;
            double delayMs=[validated[index][@"DelayMs"] doubleValue];
            if(delayMs<=0)execOne(index);
            else dispatch_after(dispatch_time(DISPATCH_TIME_NOW,(int64_t)(delayMs*NSEC_PER_MSEC)),dispatch_get_main_queue(),^{execOne(index);});
        };
        if(hasPointerEvent&&[self supportsRelativeMouse]) {
            if(self.displayView.relativeMouseMode)self.displayView.relativeMouseMode=NO;
            self.pointerDeviceSynced=YES;
            [self selectPointerDeviceWithCompletion:^{runStep(0);}];
        } else {
            runStep(0);
        }
        return;
    }
    if([command[@"Action"] isEqual:@"clipboard"]) {
        NSNumber *enabled=command[@"Enabled"];NSError *error=nil;
        if(enabled&&![VIMSession saveSharingEdit:VIMSharingPreferenceEdit(@"ClipboardEnabled",enabled)
                                     forMachine:self.machine error:&error]) {
            finish(@{@"Error":error.localizedDescription});return;
        }
        NSDictionary *values=self.machine.editableConfiguration;
        BOOL effective=self.machine.windowsGuest?VIMWindowsPreferenceEnabled(values,@"ClipboardSyncEnabled")
                                                :[values[@"ClipboardEnabled"]?:@YES boolValue];
        finish(@{@"Enabled":@(effective),@"Connected":@(self.clipboard.isConnected),@"ExchangeAllowed":@(self.clipboard.exchangeAllowed&&self.clipboard.exchangeAllowed()),@"ApplicationActive":@(NSApp.active),@"WindowKey":@(self.window.keyWindow),@"DisplaySleeping":@(self.displayView.displaySleeping),@"Provisioning":@(self.clipboardPending),@"Failure":self.clipboardFailure?:@"",@"Transport":self.clipboard.diagnosticState?:@{}});return;
    }
    if([command[@"Action"] isEqual:@"windows-agent-state"]) {
        if(!self.machine.windowsGuest){finish(@{@"Error":@"Not a Windows guest."});return;}
        NSMutableDictionary *state=[(self.windowsAgent.diagnosticState?:@{}) mutableCopy];
        if(!state[@"DevRpcEnabled"])state[@"DevRpcEnabled"]=@NO;
        if(!state[@"DevRpcAllowed"])state[@"DevRpcAllowed"]=@(self.diagnosticDirectory.length>0&&self.windowsAgent.devRpcAllowed);
        state[@"SharedFolderPort"]=@(self.sharedFolderServer.port);
        NSArray *folders=VIMActiveWindowsShares(self.machine.editableConfiguration);
        state[@"SharedFolderCount"]=@(folders.count);
        state[@"VirtioFSState"]=[self effectiveVirtioFSState];
        state[@"VirtioFSReason"]=[self effectiveVirtioFSReason];
        state[@"VirtioFSShareCount"]=@(self.windowsAgent.virtioFsShareCount>=0?self.windowsAgent.virtioFsShareCount:(NSInteger)folders.count);
        state[@"SharedFolderTransport"]=[self effectiveSharedFolderTransport];
        state[@"VirtioFSAttached"]=@(self.virtioFsDeviceAttached);
        state[@"VirtioFSGeneration"]=@(self.virtioFsSharesGeneration);
        state[@"WindowsVRAMMiB"]=@(self.launchedWindowsVRAMMiB?:VIMWindowsEffectiveVRAMMiB(self.machine.guest,self.machine.configuration));
        state[@"WindowsFirmware"]=self.launchedWindowsFirmware?:VIMWindowsFirmwareSource(self.machine.guest,self.machine.configuration);
        state[@"TPMEnabled"]=@(self.tpmDeviceAttached);
        state[@"SwtpmPID"]=@(self.swtpmTask.isRunning?self.swtpmTask.processIdentifier:0);
        state[@"TPMStateInitialized"]=@(self.machine.hasInitializedTPMState);
        state[@"ClipboardEnabled"]=@(self.clipboardSharingEnabled);
        NSDictionary *toolsState=[self guestToolsUpdateState];
        state[@"BundledGuestTools"]=toolsState[@"Bundled"]?:@{};
        state[@"GuestToolsUpdateAvailable"]=toolsState[@"Available"]?:@NO;
        finish(state);return;
    }
    if([command[@"Action"] isEqual:@"virtiofs-stats"]) {
        if(!self.machine.windowsGuest||!self.virtioFsDeviceAttached){
            finish(@{@"Error":@"VirtIO-FS is not attached to this virtual machine."});return;
        }
        if(!self.task.running||!self.control){
            finish(@{@"Error":@"Virtual machine is not running."});return;
        }
        BOOL reset=[command[@"Reset"] boolValue];
        [self.control execute:@"query-virtiofs-stats" arguments:@{@"id":@"vag_virtiofs0",@"reset":@(reset)} completion:^(id result,NSError *error){
            finish(error?@{@"Error":error.localizedDescription?:@"QMP query-virtiofs-stats failed"}:(result?:@{}));
        }];return;
    }
    if([command[@"Action"] isEqual:@"sync-shared-folders"]) {
        if(!self.machine.windowsGuest){finish(@{@"Error":@"Not a Windows guest."});return;}
        if([command[@"SharedFolders"] isKindOfClass:NSArray.class]) {
            NSError *saveErr=nil;
            if(![self.machine saveSettings:@{@"SharedFolders":command[@"SharedFolders"]} error:&saveErr]) {
                finish(@{@"OK":@NO,@"MountedDrive":self.windowsAgent.mountedDrive?:@"",@"Port":@(self.sharedFolderServer.port),@"VirtioFSState":[self effectiveVirtioFSState],@"SharedFolderTransport":[self effectiveSharedFolderTransport],@"Generation":@(self.virtioFsSharesGeneration),@"Error":saveErr.localizedDescription?:@"Failed to save SharedFolders"});
                return;
            }
            // A diagnostic batch replaces the entire validated array, unlike
            // the per-folder UI actions which already update HGFS in place.
            [self.vmwareTools loadConfiguration:self.machine.editableConfiguration];
            [self refreshSharingToolbarMenu];
        }
        [self syncWindowsSharedFoldersWithCompletion:^(BOOL ok,NSString *err){
            finish(@{@"OK":@(ok),@"MountedDrive":self.windowsAgent.mountedDrive?:@"",@"Port":@(self.sharedFolderServer.port),@"VirtioFSState":[self effectiveVirtioFSState],@"SharedFolderTransport":[self effectiveSharedFolderTransport],@"Generation":@(self.virtioFsSharesGeneration),@"Error":err?:@""});
        }];return;
    }
    if([command[@"Action"] isEqual:@"drop-files"]) {
        if(!self.machine.windowsGuest){finish(@{@"Error":@"Not a Windows guest."});return;}
        NSArray *paths=command[@"Paths"];
        if(![paths isKindOfClass:NSArray.class]||!paths.count){finish(@{@"Error":@"Provide non-empty Paths array."});return;}
        NSMutableArray<NSURL *> *urls=[NSMutableArray new];
        for(id p in paths)if([p isKindOfClass:NSString.class]&&[p isAbsolutePath])[urls addObject:[NSURL fileURLWithPath:p]];
        if(!urls.count){finish(@{@"Error":@"No valid absolute file paths."});return;}
        [self performWindowsFileDrop:urls completion:^(BOOL ok,NSArray<NSString *> *saved,NSString *err){
            finish(@{@"OK":@(ok),@"Saved":saved?:@[],@"Error":err?:@""});
        }];return;
    }
    if([command[@"Action"] isEqual:@"install-guest-tools"]) {
        if(!self.machine.windowsGuest){finish(@{@"Error":@"Not a Windows guest."});return;}
        [self mountGuestToolsWithCompletion:^(NSString *isoPath,NSUInteger slot,NSError *error){
            if(error){finish(@{@"Error":error.localizedDescription});return;}
            finish(@{@"Mounted":@YES,@"Path":isoPath?:@"",@"Slot":@(slot)});
        }];return;
    }
    if([command[@"Action"] isEqual:@"sync-guest-clock"]) {
        if(!self.machine.windowsGuest){finish(@{@"Error":@"Not a Windows guest."});return;}
        if(!self.task.running||!self.windowsAgent.isConnected){finish(@{@"OK":@NO,@"Error":@"Windows Guest Agent is not connected."});return;}
        double ts=[command[@"UnixSeconds"] isKindOfClass:NSNumber.class]?[command[@"UnixSeconds"] doubleValue]:NSDate.date.timeIntervalSince1970;
        [self.windowsAgent syncClockWithUnixSeconds:ts completion:^(BOOL ok,int64_t driftMs,NSString *err){
            finish(@{@"OK":@(ok),@"DriftMs":@(driftMs),@"Error":err?:@""});
        }];return;
    }
    if([command[@"Action"] isEqual:@"probe-windows-arch"]) {
        if(!self.machine.windowsGuest){finish(@{@"Error":@"Not a Windows guest."});return;}
        if(!self.task.running||!self.control){finish(@{@"Error":@"Virtual machine is not running."});return;}
        VIMProbeWindowsArchitecture(self.control,^(NSString *arch){
            finish(@{@"Architecture":arch?:@"",@"Detected":@(arch.length>0)});
        });return;
    }
    if([command[@"Action"] isEqual:@"windows-clipboard-sync"]) {
        if(!self.machine.windowsGuest){finish(@{@"Error":@"Not a Windows guest."});return;}
        if([command[@"BypassFocus"] isKindOfClass:NSNumber.class])self.windowsDiagnosticClipboardBypass=[command[@"BypassFocus"] boolValue];
        NSString *text=command[@"Text"];
        NSString *pngPath=command[@"ImagePNGPath"];
        if([text isKindOfClass:NSString.class]) {
            BOOL sent=[self.windowsAgent sendClipboardText:text orPNGData:nil];
            finish(@{@"Sent":@(sent),@"Type":@"text",@"Diagnostic":self.windowsAgent.diagnosticState?:@{}});return;
        }
        if([pngPath isKindOfClass:NSString.class]&&pngPath.isAbsolutePath) {
            NSData *png=[NSData dataWithContentsOfFile:pngPath];
            BOOL sent=png.length?[self.windowsAgent sendClipboardText:nil orPNGData:png]:NO;
            finish(@{@"Sent":@(sent),@"Type":@"image",@"Bytes":@(png.length),@"Diagnostic":self.windowsAgent.diagnosticState?:@{}});return;
        }
        NSPasteboard *pb=NSPasteboard.generalPasteboard;
        NSString *pbText=[pb stringForType:NSPasteboardTypeString];
        NSData *pbPNG=[pb dataForType:NSPasteboardTypePNG];
        finish(@{@"PasteboardText":pbText?:@"",@"PasteboardPNGBytes":@(pbPNG.length),@"Diagnostic":self.windowsAgent.diagnosticState?:@{}});return;
    }
    if([command[@"Action"] isEqual:@"windows-exec"]||[command[@"Action"] isEqual:@"guest-exec"]) {
        if(!self.machine.windowsGuest){finish(@{@"Error":@"Not a Windows guest."});return;}
        NSDictionary *(^execError)(NSString *)=^NSDictionary *(NSString *msg){
            return @{@"OK":@NO,@"ExitCode":@(-1),@"TimedOut":@NO,@"Stdout":@"",@"Stderr":@"",@"StdoutEncoding":@"",@"StderrEncoding":@"",@"Error":msg};
        };
        if(!self.diagnosticDirectory.length||!self.windowsAgent||!self.windowsAgent.devRpcAllowed){
            finish(execError(@"Dev Harness RPC requires --guest-diagnostics mode."));return;
        }
        if(!self.task.running||!self.windowsAgent.isConnected){
            finish(execError(@"Windows Guest Agent is not connected."));return;
        }
        NSString *cmd=nil;
        BOOL defaultShell=YES;
        if([command[@"Command"] isKindOfClass:NSString.class]&&[command[@"Command"] length]) {
            cmd=command[@"Command"];
            defaultShell=YES;
        } else if([command[@"Executable"] isKindOfClass:NSString.class]&&[command[@"Executable"] length]) {
            id rawArgs=command[@"Arguments"];
            NSArray *args=@[];
            if(rawArgs) {
                if(![rawArgs isKindOfClass:NSArray.class]){finish(execError(@"Invalid Arguments array."));return;}
                for(id arg in (NSArray *)rawArgs)if(![arg isKindOfClass:NSString.class]){finish(execError(@"Invalid argument."));return;}
                args=(NSArray *)rawArgs;
            }
            cmd=VIMWindowsJoinCommandLine(command[@"Executable"],args);
            defaultShell=NO;
        } else {
            finish(execError(@"Provide non-empty Command or Executable."));return;
        }
        if(command[@"Cwd"]&&![command[@"Cwd"] isKindOfClass:NSString.class]){finish(execError(@"Invalid Cwd."));return;}
        NSString *cwd=command[@"Cwd"];
        BOOL shell=[command[@"Shell"] isKindOfClass:NSNumber.class]?[command[@"Shell"] boolValue]:defaultShell;
        BOOL elevated=[command[@"Elevated"] isKindOfClass:NSNumber.class]?[command[@"Elevated"] boolValue]:NO;
        NSInteger timeoutMs=[command[@"TimeoutMs"] isKindOfClass:NSNumber.class]?[command[@"TimeoutMs"] integerValue]:60000;
        [self.windowsAgent executeDevCommand:cmd cwd:cwd shell:shell elevated:elevated timeoutMs:timeoutMs completion:^(NSDictionary<NSString *,id> *result){
            finish(result);
        }];return;
    }
    if([command[@"Action"] isEqual:@"windows-stage-http"]) {
        if(!self.machine.windowsGuest){finish(@{@"Error":@"Not a Windows guest."});return;}
        NSDictionary *(^stageError)(NSString *)=^NSDictionary *(NSString *msg){
            return @{@"OK":@NO,@"Bytes":@0,@"Sha256":@"",@"Dest":@"",@"Error":msg};
        };
        if(!self.diagnosticDirectory.length||!self.windowsAgent||!self.windowsAgent.devRpcAllowed){
            finish(stageError(@"Dev Harness RPC requires --guest-diagnostics mode."));return;
        }
        if(!self.task.running||!self.windowsAgent.isConnected){
            finish(stageError(@"Windows Guest Agent is not connected."));return;
        }
        id rawURL=command[@"URL"]?:command[@"Url"];
        id rawDest=command[@"Dest"];
        id rawSha=command[@"Sha256"]?:command[@"SHA256"];
        if(![rawURL isKindOfClass:NSString.class]||![rawDest isKindOfClass:NSString.class]){
            finish(stageError(@"Provide URL and Dest strings."));return;
        }
        if(rawSha&&![rawSha isKindOfClass:NSString.class]){
            finish(stageError(@"Invalid Sha256 string."));return;
        }
        NSInteger timeoutMs=[command[@"TimeoutMs"] isKindOfClass:NSNumber.class]?[command[@"TimeoutMs"] integerValue]:120000;
        [self.windowsAgent stageHTTPURL:rawURL destination:rawDest sha256:rawSha timeoutMs:timeoutMs completion:^(NSDictionary<NSString *,id> *result){
            finish(result);
        }];return;
    }
    if([command[@"Action"] isEqual:@"windows-query-events"]) {
        if(!self.machine.windowsGuest){finish(@{@"Error":@"Not a Windows guest."});return;}
        NSDictionary *(^eventsError)(NSString *)=^NSDictionary *(NSString *msg){
            return @{@"OK":@NO,@"Log":@"",@"Count":@0,@"Events":@[],@"Error":msg};
        };
        if(!self.diagnosticDirectory.length||!self.windowsAgent||!self.windowsAgent.devRpcAllowed){
            finish(eventsError(@"Dev Harness RPC requires --guest-diagnostics mode."));return;
        }
        if(!self.task.running||!self.windowsAgent.isConnected){
            finish(eventsError(@"Windows Guest Agent is not connected."));return;
        }
        if(command[@"Log"]&&![command[@"Log"] isKindOfClass:NSString.class]){
            finish(eventsError(@"Invalid Log string."));return;
        }
        NSString *logName=[command[@"Log"] length]?command[@"Log"]:@"System";
        NSInteger maxCount=[command[@"MaxCount"] isKindOfClass:NSNumber.class]?[command[@"MaxCount"] integerValue]:20;
        NSInteger timeoutMs=[command[@"TimeoutMs"] isKindOfClass:NSNumber.class]?[command[@"TimeoutMs"] integerValue]:30000;
        [self.windowsAgent queryEventLog:logName maxCount:maxCount timeoutMs:timeoutMs completion:^(NSDictionary<NSString *,id> *result){
            finish(result);
        }];return;
    }
    if([command[@"Action"] isEqual:@"windows-install-driver"]) {
        if(!self.machine.windowsGuest){finish(@{@"Error":@"Not a Windows guest."});return;}
        NSDictionary *(^installError)(NSString *)=^NSDictionary *(NSString *msg){
            return @{@"OK":@NO,@"ExitCode":@(-1),@"TimedOut":@NO,@"NeedsReboot":@NO,@"Output":@"",@"Error":msg};
        };
        if(!self.diagnosticDirectory.length||!self.windowsAgent||!self.windowsAgent.devRpcAllowed){
            finish(installError(@"Dev Harness RPC requires --guest-diagnostics mode."));return;
        }
        if(!self.task.running||!self.windowsAgent.isConnected){
            finish(installError(@"Windows Guest Agent is not connected."));return;
        }
        id rawInf=command[@"Inf"]?:command[@"INF"];
        id rawCert=command[@"Cert"];
        if(![rawInf isKindOfClass:NSString.class]||![rawInf length]){
            finish(installError(@"Provide non-empty Inf string."));return;
        }
        if(rawCert&&![rawCert isKindOfClass:NSString.class]){
            finish(installError(@"Invalid Cert string."));return;
        }
        BOOL elevated=[command[@"Elevated"] isKindOfClass:NSNumber.class]?[command[@"Elevated"] boolValue]:YES;
        NSInteger timeoutMs=[command[@"TimeoutMs"] isKindOfClass:NSNumber.class]?[command[@"TimeoutMs"] integerValue]:180000;
        [self.windowsAgent installDriverINF:rawInf certPath:rawCert elevated:elevated timeoutMs:timeoutMs completion:^(NSDictionary<NSString *,id> *result){
            finish(result);
        }];return;
    }
    if([command[@"Action"] isEqual:@"stage-probe"]) {
        NSURL *input=[NSURL fileURLWithPath:[self.diagnosticDirectory stringByAppendingPathComponent:@"Transfer.bin"]];
        double start=NSProcessInfo.processInfo.systemUptime;
        [self.guestAgent connectWithCompletion:^(NSError *error){
            if(error){finish(@{@"Error":error.localizedDescription});return;}
            // Exercise the production private staging and acknowledged transfer.
            // stageFiles confines output to a fresh root-owned staging dir.
            [self.guestAgent stageFiles:@{@"Transfer.bin":input} progress:nil completion:^(NSDictionary *receipt,NSError *failure){
                if(failure){finish(@{@"Error":failure.localizedDescription});return;}
                finish(@{@"Transfer":receipt,@"Seconds":@(NSProcessInfo.processInfo.systemUptime-start)});
            }];
        }];return;
    }
    NSString *path=command[@"Executable"];NSArray *arguments=command[@"Arguments"];
    if(self.machine.windowsGuest) {
        NSDictionary *(^execError)(NSString *)=^NSDictionary *(NSString *msg){
            return @{@"OK":@NO,@"ExitCode":@(-1),@"TimedOut":@NO,@"Stdout":@"",@"Stderr":@"",@"StdoutEncoding":@"",@"StderrEncoding":@"",@"Error":msg};
        };
        if(![path isKindOfClass:NSString.class]||!path.length||![arguments isKindOfClass:NSArray.class]){finish(execError(@"Invalid command"));return;}
        for(id argument in arguments)if(![argument isKindOfClass:NSString.class]){finish(execError(@"Invalid argument"));return;}
        if(command[@"PrivateInput"]){finish(execError(@"PrivateInput is not supported for Windows Dev Harness exec."));return;}
        if(!self.diagnosticDirectory.length||!self.windowsAgent||!self.windowsAgent.devRpcAllowed){finish(execError(@"Dev Harness RPC requires --guest-diagnostics mode."));return;}
        if(!self.task.running||!self.windowsAgent.isConnected){finish(execError(@"Windows Guest Agent is not connected."));return;}
        if(command[@"Cwd"]&&![command[@"Cwd"] isKindOfClass:NSString.class]){finish(execError(@"Invalid Cwd."));return;}
        NSString *cmdLine=VIMWindowsJoinCommandLine(path,arguments);
        NSString *cwd=command[@"Cwd"];
        BOOL shell=[command[@"Shell"] isKindOfClass:NSNumber.class]?[command[@"Shell"] boolValue]:NO;
        BOOL elevated=[command[@"Elevated"] isKindOfClass:NSNumber.class]?[command[@"Elevated"] boolValue]:NO;
        NSInteger timeoutMs=[command[@"TimeoutMs"] isKindOfClass:NSNumber.class]?[command[@"TimeoutMs"] integerValue]:60000;
        [self.windowsAgent executeDevCommand:cmdLine cwd:cwd shell:shell elevated:elevated timeoutMs:timeoutMs completion:^(NSDictionary<NSString *,id> *result){
            finish(result);
        }];return;
    }
    if(![path isKindOfClass:NSString.class]||!path.isAbsolutePath||![arguments isKindOfClass:NSArray.class]){finish(@{@"Error":@"Invalid command"});return;}
    for(id argument in arguments)if(![argument isKindOfClass:NSString.class]){finish(@{@"Error":@"Invalid argument"});return;}
    NSData *standardInput=nil;
    if(command[@"PrivateInput"]){
        // Development-only cold operation: secrets go through the existing
        // agent's stdin, never argv/Request.json or diagnostic output. Consume
        // a single private, bounded file inside the already-validated local
        // diagnostics directory; never follow an arbitrary path or symlink.
        if(![command[@"PrivateInput"] isEqual:@"Input.bin"]){finish(@{@"Error":@"Invalid private input"});return;}
        NSString *inputPath=[self.diagnosticDirectory stringByAppendingPathComponent:@"Input.bin"];
        int fd=open(inputPath.fileSystemRepresentation,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
        struct stat inputInfo;NSMutableData *input=[NSMutableData data];BOOL valid=fd>=0;
        if(valid)valid=!fstat(fd,&inputInfo)&&S_ISREG(inputInfo.st_mode)&&inputInfo.st_uid==getuid()&&
            inputInfo.st_nlink==1&&!(inputInfo.st_mode&0077)&&inputInfo.st_size>=0&&inputInfo.st_size<=16384;
        if(valid){
            unsigned char chunk[2048];ssize_t count;
            while((count=read(fd,chunk,sizeof(chunk)))!=0){
                if(count<0){if(errno==EINTR)continue;valid=NO;break;}
                if(input.length+(NSUInteger)count>16384){valid=NO;break;}[input appendBytes:chunk length:(NSUInteger)count];
            }
            if(valid)valid=input.length==(NSUInteger)inputInfo.st_size;
        }
        if(fd>=0)close(fd);
        if(!valid||unlink(inputPath.fileSystemRepresentation)){finish(@{@"Error":@"Private input could not be consumed safely"});return;}
        standardInput=input;
    }
    [self.guestAgent connectWithCompletion:^(NSError *error){
        if(error){finish(@{@"Error":error.localizedDescription});return;}
        // An observation deadline must not discard the process handle for a
        // native installer/cache rebuild which is still legitimately running.
        // The diagnostic CLI can stop observing without cancelling this task.
        [self.guestAgent runExecutable:path arguments:arguments standardInput:standardInput timeout:0 completion:^(NSDictionary *result,NSError *failure){
            if(failure){finish(@{@"Error":failure.localizedDescription});return;}
            finish(@{@"ExitCode":result[@"exitcode"]?:@(-1),@"Signal":result[@"signal"]?:@0,
                @"Stdout":[[NSString alloc] initWithData:result[@"stdout"]?:NSData.data encoding:NSUTF8StringEncoding]?:@"",
                @"Stderr":[[NSString alloc] initWithData:result[@"stderr"]?:NSData.data encoding:NSUTF8StringEncoding]?:@""});
        }];
    }];
}
- (void)enforceGuestSleepPolicyForBoot:(NSString *)boot nativeIdleGuard:(BOOL)guarded {
    if(!boot.length||[boot isEqual:self.sleepDisabledBoot]||!self.task.running)return;
    // v1 has no reliable S3/S4 resume on either graphics stack. Apply the
    // same native root-domain policy to Pre-Metal desktops too; their status
    // branch returns before the modern setup path below. Keep display sleep
    // independent. One cold command per boot, no per-frame or idle polling.
    self.sleepDisabledBoot=boot;
    if([self.machine.guest isEqual:@"tiger"]&&guarded)return;
    // Tiger lacks "disablesleep". Its agent normally cancels native idle
    // sleep notifications without changing preferences. Retain a compatible
    // fallback for an older/unavailable guard, not an endlessly failing command.
    NSArray *arguments=[self.machine.guest isEqual:@"tiger"]?@[@"-a",@"sleep",@"0"]:
        @[@"-a",@"sleep",@"0",@"disablesleep",@"1"];
    NSString *runtime=self.runtimeDirectory;
    __weak VIMSession *weakSelf=self;
    [self.guestAgent runExecutable:@"/usr/bin/pmset" arguments:arguments timeout:30 completion:^(NSDictionary *result,NSError *failure){
        VIMSession *session=weakSelf;
        // A late failure from an old session must not clear a newer boot's
        // confirmed policy or schedule work against a replacement VM process.
        if(![session.runtimeDirectory isEqual:runtime]||![session.sleepDisabledBoot isEqual:boot])return;
        if(failure||![result[@"exitcode"] isEqual:@0])session.sleepDisabledBoot=nil;
    }];
}
- (BOOL)verifyHostAssemblyGraphicsWithReport:(NSDictionary *)report {
    NSString *boot=report[@"BootSessionUUID"];
    // Do not retire the download after an offscreen Metal test while the
    // first desktop is still using its temporary boot display mode.
    if(self.hostAssemblyDisplayBootstrap||[boot isEqual:self.hostAssemblyCheckedBoot]||
       ![self.machine hostAssemblyNeedsGraphicsVerificationWithGuestReport:report])return NO;
    if(![boot isEqual:self.hostAssemblyRetryBoot]) {
        self.hostAssemblyRetryBoot=boot;self.hostAssemblyTransportFailures=0;self.hostAssemblyRetryAfter=0;
    }
    if(NSProcessInfo.processInfo.systemUptime<self.hostAssemblyRetryAfter)return NO;
    self.preparing=YES;
    NSString *runtime=self.runtimeDirectory;
    NSURL *tool=[NSBundle.mainBundle.resourceURL URLByAppendingPathComponent:@"Runtime/GuestTools/guest-install"];
    __weak VIMSession *weakSelf=self;
    void (^finish)(NSDictionary *,NSError *)=^(NSDictionary *result,NSError *failure){
        VIMSession *session=weakSelf;
        if(!session.task.running||![session.runtimeDirectory isEqual:runtime])return;
        session.preparing=NO;
        // A slow first login can temporarily interrupt the agent. Do not
        // mistake a missing reply for a completed GPU test or retry a
        // definitive driver failure. The normal status timer drives retries.
        if(failure||[result[@"exitcode"] isEqual:@75]) {
            session.hostAssemblyTransportFailures=MIN(4,session.hostAssemblyTransportFailures+1);
            session.hostAssemblyRetryAfter=NSProcessInfo.processInfo.systemUptime+
                (30U<<session.hostAssemblyTransportFailures);
        } else session.hostAssemblyCheckedBoot=boot;
        NSData *data=result[@"stdout"];
        id evidence=[result[@"exitcode"] isEqual:@0]&&[data isKindOfClass:NSData.class]?
            [NSJSONSerialization JSONObjectWithData:data options:0 error:nil]:nil;
        NSError *saveError=nil;
        BOOL verified=!failure&&[evidence isKindOfClass:NSDictionary.class]&&
            [session.machine recordHostAssemblyGraphicsVerification:evidence guestReport:report error:&saveError];
        NSString *diagnostic=[[NSString alloc] initWithData:result[@"stderr"]?:NSData.data encoding:NSUTF8StringEncoding];
        NSString *message=verified?@"Host-assembled desktop verified on Apple PVG.":
            (failure.localizedDescription?:saveError.localizedDescription?:(diagnostic.length?diagnostic:@"No matching PVG verification was returned."));
        [session.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] Host assembly: %@\n",message] dataUsingEncoding:NSUTF8StringEncoding]];
        [session refreshGuestStatus];
    };
    if(self.machine.hasHostStagedPVGVerifier) {
        BOOL initial=self.machine.hasHostStagedInitialPreferences;
        [self.guestAgent runExecutable:@"/Library/Application Support/Virtual Intel Mac/host-assembly-verify"
            arguments:@[initial?@"--prepare-host-desktop":@"--verify-pvg-device"] timeout:0 completion:finish];
        return YES;
    }
    [self.guestAgent stageFiles:@{@"guest-install":tool} progress:nil completion:^(NSDictionary *staged,NSError *error){
        NSString *directory=staged[@"Directory"];
        if(error||!directory.length){finish(nil,error);return;}
        NSString *path=[directory stringByAppendingPathComponent:@"guest-install"];
        [weakSelf.guestAgent runExecutable:@"/bin/sh" arguments:@[@"-c",
            @"/bin/chmod 700 \"$1\" && \"$1\" --verify-pvg-device; result=$?; /bin/rm -f \"$1\"; /bin/rmdir \"${1%/*}\"; exit \"$result\"",
            @"verify-host-assembly",path] timeout:120 completion:finish];
    }];
    return YES;
}
/*
 * Tiger guests created before setup seeded Software Update's ignore list can
 * still be offered updates that replace the files the Tiger graphics support
 * depends on (VIMTigerSoftwareUpdatePolicy.h). Once per boot, as soon as the
 * root guest agent answers, add any missing label to the same InactiveUpdates
 * key Ignore Update writes. Existing ignores are kept; nothing else changes.
 */
- (void)ensureTigerSoftwareUpdateIgnores {
    if(![self.machine.guest isEqual:@"tiger"]||self.tigerUpdateIgnoresChecked||self.tigerUpdateIgnoresPending)return;
    self.tigerUpdateIgnoresPending=YES;
    __weak VIMSession *weakSelf=self;
    VIMGuestAgent *agent=self.guestAgent;
    [agent connectWithCompletion:^(NSError *error){
        VIMSession *session=weakSelf;
        if(!session||session.guestAgent!=agent||!session.task.running||error){if(session)session.tigerUpdateIgnoresPending=NO;return;}
        // $1: the plist path; then the labels. Prints each label it adds.
        NSString *script=@"f=$1; shift; d=${f%.plist}; for label in \"$@\"; do "
            "/usr/bin/defaults read \"$d\" InactiveUpdates 2>/dev/null | /usr/bin/grep -F -q \"$label\" && continue; "
            "/usr/bin/defaults write \"$d\" InactiveUpdates -array-add \"$label\" || exit 1; echo \"$label\"; done; "
            "/usr/bin/chgrp admin \"$f\" 2>/dev/null; /bin/chmod 644 \"$f\" 2>/dev/null; exit 0";
        NSMutableArray *arguments=[@[@"-c",script,@"vim-tiger-update-ignores",
            [@"/" stringByAppendingString:VIMTigerSoftwareUpdatePreferences]] mutableCopy];
        [arguments addObjectsFromArray:VIMTigerIgnoredSoftwareUpdates()];
        [agent runExecutable:@"/bin/sh" arguments:arguments timeout:30 completion:^(NSDictionary *result,NSError *failure){
            VIMSession *current=weakSelf;if(!current)return;
            current.tigerUpdateIgnoresPending=NO;
            BOOL done=!failure&&[result[@"exitcode"] isEqual:@0];
            // A bounded number of real command failures per boot; an agent
            // that is not answering yet simply retries on the next refresh.
            if(done||++current.tigerUpdateIgnoresFailures>=3)current.tigerUpdateIgnoresChecked=YES;
            NSData *output=done?result[@"stdout"]:nil;
            NSString *added=[output isKindOfClass:NSData.class]?[[NSString alloc] initWithData:output encoding:NSUTF8StringEncoding]:nil;
            added=[added stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
            if(added.length)[current.log writeData:[[NSString stringWithFormat:
                @"\n[ChimeraVM] Software Update: ignoring %@\n",[added stringByReplacingOccurrencesOfString:@"\n" withString:@", "]]
                dataUsingEncoding:NSUTF8StringEncoding]];
        }];
    }];
}
/*
 * The first installed boot after a classic installer still has the
 * installer attached (InstallState "installing"), so the session starts
 * with the installer's 15% fallback. The installed 10.5-10.9 driver binds
 * the tablet with an explicit zero, and Setup Assistant never reaches the
 * desktop check: input was squeezed into the middle 85% (issues #2, #21).
 * Read the bound driver once per boot as soon as the guest agent answers.
 */
- (void)observeLegacyTabletDuringSetup {
    if(!self.legacyTabletGuest||self.legacyTabletObserved||self.legacyTabletObservationPending)return;
    self.legacyTabletObservationPending=YES;
    __weak VIMSession *weakSelf=self;
    VIMGuestAgent *agent=self.guestAgent;
    [agent connectWithCompletion:^(NSError *error){
        VIMSession *session=weakSelf;
        if(!session||session.guestAgent!=agent||!session.task.running){if(session)session.legacyTabletObservationPending=NO;return;}
        if(error){session.legacyTabletObservationPending=NO;return;}
        [session observeLegacyTabletWithAgent:agent completion:^{weakSelf.legacyTabletObservationPending=NO;}];
    }];
}
- (void)observeLegacyTabletWithAgent:(VIMGuestAgent *)agent completion:(void (^)(void))completion {
    // Bounded per boot: the tablet binds early, and polling is every few seconds.
    if(++self.legacyTabletObservationAttempts>40){self.legacyTabletObserved=YES;completion();return;}
    __weak VIMSession *weakSelf=self;
    // Leopard's original driver ignores the zero override; include its
    // actually loaded version in the same one-shot observation.
    BOOL leopard=[self.machine.guest isEqual:@"leopard"];
    [agent runExecutable:leopard?@"/bin/sh":@"/usr/sbin/ioreg"
        arguments:leopard?@[@"-c",@"/usr/sbin/ioreg -r -c IOHIDEventDriver -d 1 -l -w 0; /usr/sbin/kextstat -b com.apple.iokit.IOHIDFamily"]:
            @[@"-r",@"-c",@"IOHIDEventDriver",@"-d",@"1",@"-l",@"-w",@"0"] timeout:0
        completion:^(NSDictionary *reply,NSError *ignored){
            VIMSession *live=weakSelf;if(!live||live.guestAgent!=agent||!live.task.running){completion();return;}
            if(!ignored&&[reply[@"exitcode"] isEqual:@0]){
                NSString *registry=[[NSString alloc] initWithData:reply[@"stdout"]?:NSData.data encoding:NSUTF8StringEncoding];
                // Conclusive only once the QEMU tablet's event driver is bound.
                // Without an explicit override (installer safe-boot driver),
                // keep the seeded fallback.
                if([registry containsString:@"\"Product\" = \"QEMU USB Tablet\""]) {
                    live.legacyTabletObserved=YES;
                    NSNumber *trim=VIMObservedTabletTrim(registry);
                    if(trim)live.automaticTabletTrim=trim.unsignedIntegerValue;
                    live.tabletTrim=VIMConfiguredTabletTrim(live.machine.editableConfiguration,live.automaticTabletTrim);
                    [live.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] Tablet range removal: %@ (applied %lu%%)\n",
                        trim?:@"none",(unsigned long)live.tabletTrim] dataUsingEncoding:NSUTF8StringEncoding]];
                }
            }
            completion();
        }];
}
- (void)refreshGuestStatus {
    if(self.machine.windowsGuest) {
        if(self.windowsAgent.isConnected) {
            self.guestIPAddresses=self.windowsAgent.guestIPAddresses;
            NSString *ip=self.guestIPAddresses.firstObject;
            self.guestStatus.stringValue=ip.length?[NSString stringWithFormat:VIMLocalized(@"session.running-with-ip", @"Running (%@)"),ip]:VIMLocalized(@"session.running", @"Running");
        } else {
            self.guestStatus.stringValue=self.vmwareTools.connected?
                VIMLocalized(@"session.vmware-tools-connected", @"VMware Tools connected"):
                VIMLocalized(@"session.vmware-tools-disconnected", @"VMware Tools disconnected");
        }
        return;
    }
    if(self.guestPending||self.preparing||self.shutdownRequested||self.relaunchForGraphics||!self.task.running)return;
    if(self.diagnosticPending||self.clipboardPending||self.bootPolicyPending) {
        // A one-shot status timer may fire during a diagnostic command. Keep
        // the normal production readiness/verification loop alive afterward.
        [self.guestTimer invalidate];
        __weak VIMSession *weakSelf=self;
        self.guestTimer=[NSTimer scheduledTimerWithTimeInterval:15 repeats:NO block:^(NSTimer *timer){[weakSelf refreshGuestStatus];}];
        return;
    }
    [self ensureTigerSoftwareUpdateIgnores];
    if(self.machine.preMetalGuest&&!self.openGLDesktopMonitoring){
        if([self.machine.guest isEqual:@"tiger"]&&!self.machine.passthroughOpenGLEnabled){
            // Native Tiger installation is available before its separate GL
            // payload is qualified. Do not run Darwin9 controls or display a
            // false missing-accelerator error during the native installer.
            // Enabling the actual GL profile later must use the normal strict
            // coordinator/verification gates; never mark setup complete here.
            self.guestStatus.stringValue=VIMLocalized(@"session.mac-os-x-tiger-native-installation", @"Mac OS X Tiger — native installation");return;
        }
        // Process-local development opt-in only: keep the real boot, drivers,
        // display and agent available while inspecting a cold native service.
        // Explicit --resume-setup enters the unchanged production coordinator.
        [self observeLegacyTabletDuringSetup];
        if(self.developmentSetupDeferred){
            self.guestStatus.stringValue=VIMLocalized(@"session.automatic-setup-paused-for-diagnostics", @"Automatic setup paused for diagnostics");
            // Deferring installation must not freeze the pre-agent pointer
            // fallback. Stop this diagnostic-only retry once the driver binds.
            if(self.legacyTabletGuest&&!self.legacyTabletObserved) {
                [self.guestTimer invalidate];__weak VIMSession *weakSelf=self;
                self.guestTimer=[NSTimer scheduledTimerWithTimeInterval:15 repeats:NO block:^(NSTimer *timer){[weakSelf refreshGuestStatus];}];
            }
            return;
        }
        [self refreshOpenGLSetup];return;
    }
    if(!self.guestStatusTool.length) {
        self.guestStatus.stringValue=VIMLocalized(@"session.guest-setup-tool-is-missing", @"Guest setup tool is missing");return;
    }
    self.guestPending=YES;
    __weak VIMSession *weakSelf=self;
    [self.guestAgent connectWithCompletion:^(NSError *error) {
        VIMSession *session=weakSelf;if(!session.task.running)return;
        if(error){[session finishGuestStatus:nil error:error];return;}
        if(session.machine.preMetalGuest){
            VIMGuestAgent *agent=session.guestAgent;
            [agent collectInstalledOpenGLDesktopStatus:^(NSDictionary *report,NSError *failure){
                VIMSession *current=weakSelf;if(current.guestAgent!=agent||!current.task.running)return;
                if(failure||!current.legacyTabletGuest||current.legacyTabletObserved){[current finishGuestStatus:report error:failure];return;}
                [current observeLegacyTabletWithAgent:agent completion:^{[weakSelf finishGuestStatus:report error:nil];}];
            }];return;
        }
        [session.guestAgent collectStatusWithTool:session.guestStatusTool completion:^(NSDictionary *report,NSError *failure) {
            [weakSelf finishGuestStatus:report error:failure];
        }];
    }];
}
- (void)dismissSetupNotice {
    if(self.previewSetupNotice)return;
    [self removeSetupNotice];
}
- (void)removeSetupNotice {
    [self.setupNotice removeFromSuperview];self.setupNotice=nil;self.setupNoticeHeading=nil;
}
- (void)removeFileTransferHUD {
    [self.transferHUDShowTimer invalidate];self.transferHUDShowTimer=nil;
    [self.transferHUDHideTimer invalidate];self.transferHUDHideTimer=nil;
    self.pendingTransferProgress=nil;
    [self.transferHUD removeFromSuperview];
    self.transferHUD=nil;
    self.transferHUDIcon=nil;
    self.transferHUDTitle=nil;
    self.transferHUDDetail=nil;
    self.transferHUDProgress=nil;
    self.transferHUDCancelButton=nil;
}
- (void)cancelFileTransferHUD:(id)sender {
    (void)sender;
    [self.vmwareTools cancelActiveFileTransfer];
}
- (void)ensureFileTransferHUD {
    if(self.transferHUD||!self.window.contentView)return;
    NSView *content=self.window.contentView;
    NSView *container=[NSView new];
    container.wantsLayer=YES;
    container.layer.shadowColor=NSColor.blackColor.CGColor;
    container.layer.shadowOpacity=.30;
    container.layer.shadowRadius=14;
    container.layer.shadowOffset=CGSizeMake(0,-5);
    container.translatesAutoresizingMaskIntoConstraints=NO;

    NSVisualEffectView *material=[NSVisualEffectView new];
    material.material=NSVisualEffectMaterialHUDWindow;
    material.blendingMode=NSVisualEffectBlendingModeWithinWindow;
    material.state=NSVisualEffectStateActive;
    material.wantsLayer=YES;
    material.layer.cornerRadius=14;
    material.layer.masksToBounds=YES;
    material.layer.borderWidth=0.5;
    material.layer.borderColor=[NSColor separatorColor].CGColor;
    material.translatesAutoresizingMaskIntoConstraints=NO;
    [container addSubview:material];

    NSImageView *icon=[NSImageView imageViewWithImage:[NSImage imageWithSystemSymbolName:@"arrow.down.doc.fill" accessibilityDescription:nil]];
    icon.contentTintColor=NSColor.controlAccentColor;
    [icon setContentHuggingPriority:NSLayoutPriorityRequired forOrientation:NSLayoutConstraintOrientationHorizontal];

    NSTextField *title=[NSTextField labelWithString:@""];
    title.font=[NSFont systemFontOfSize:13 weight:NSFontWeightSemibold];
    title.lineBreakMode=NSLineBreakByTruncatingMiddle;
    [title setContentCompressionResistancePriority:NSLayoutPriorityDefaultLow forOrientation:NSLayoutConstraintOrientationHorizontal];

    NSStackView *header=[NSStackView stackViewWithViews:@[icon,title]];
    header.orientation=NSUserInterfaceLayoutOrientationHorizontal;
    header.alignment=NSLayoutAttributeCenterY;
    header.spacing=7;

    NSProgressIndicator *bar=[NSProgressIndicator new];
    bar.style=NSProgressIndicatorStyleBar;
    bar.controlSize=NSControlSizeSmall;
    bar.indeterminate=NO;
    bar.minValue=0;
    bar.maxValue=100;
    bar.doubleValue=0;
    bar.translatesAutoresizingMaskIntoConstraints=NO;

    NSTextField *detail=[NSTextField labelWithString:@""];
    detail.font=[NSFont monospacedDigitSystemFontOfSize:11 weight:NSFontWeightRegular];
    detail.textColor=NSColor.secondaryLabelColor;
    detail.lineBreakMode=NSLineBreakByTruncatingTail;

    NSStackView *stack=[NSStackView stackViewWithViews:@[header,bar,detail]];
    stack.orientation=NSUserInterfaceLayoutOrientationVertical;
    stack.alignment=NSLayoutAttributeLeading;
    stack.spacing=6;
    stack.translatesAutoresizingMaskIntoConstraints=NO;

    NSButton *cancel=[NSButton buttonWithImage:[NSImage imageWithSystemSymbolName:@"xmark.circle.fill"
        accessibilityDescription:VIMLocalized(@"session.cancel-file-transfer", @"Cancel file transfer")]
        target:self action:@selector(cancelFileTransferHUD:)];
    cancel.bordered=NO;
    cancel.toolTip=VIMLocalized(@"session.cancel-file-transfer", @"Cancel file transfer");
    cancel.translatesAutoresizingMaskIntoConstraints=NO;

    [material addSubview:stack];
    [material addSubview:cancel];
    [content addSubview:container positioned:NSWindowAbove relativeTo:self.displayView];

    NSLayoutConstraint *preferredWidth=[container.widthAnchor constraintEqualToConstant:380];
    preferredWidth.priority=NSLayoutPriorityDefaultHigh;
    [NSLayoutConstraint activateConstraints:@[
        preferredWidth,
        [container.centerXAnchor constraintEqualToAnchor:content.centerXAnchor],
        [container.bottomAnchor constraintEqualToAnchor:content.bottomAnchor constant:-24],
        [container.widthAnchor constraintLessThanOrEqualToAnchor:content.widthAnchor constant:-32],
        [material.leadingAnchor constraintEqualToAnchor:container.leadingAnchor],
        [material.trailingAnchor constraintEqualToAnchor:container.trailingAnchor],
        [material.topAnchor constraintEqualToAnchor:container.topAnchor],
        [material.bottomAnchor constraintEqualToAnchor:container.bottomAnchor],
        [stack.leadingAnchor constraintEqualToAnchor:container.leadingAnchor constant:16],
        [stack.trailingAnchor constraintEqualToAnchor:cancel.leadingAnchor constant:-10],
        [stack.topAnchor constraintEqualToAnchor:container.topAnchor constant:12],
        [stack.bottomAnchor constraintEqualToAnchor:container.bottomAnchor constant:-12],
        [bar.widthAnchor constraintEqualToAnchor:stack.widthAnchor],
        [cancel.trailingAnchor constraintEqualToAnchor:container.trailingAnchor constant:-12],
        [cancel.topAnchor constraintEqualToAnchor:container.topAnchor constant:10],
        [cancel.widthAnchor constraintEqualToConstant:22],
        [cancel.heightAnchor constraintEqualToConstant:22],
    ]];

    self.transferHUD=container;
    self.transferHUDIcon=icon;
    self.transferHUDTitle=title;
    self.transferHUDDetail=detail;
    self.transferHUDProgress=bar;
    self.transferHUDCancelButton=cancel;
}
- (void)applyFileTransferProgressToHUD:(VIMFileTransferProgress *)progress {
    [self ensureFileTransferHUD];
    if(!self.transferHUD)return;
    NSString *itemName=progress.currentItemName.length?progress.currentItemName:VIMLocalized(@"session.transfer-files", @"Files");
    NSString *doneStr=[NSByteCountFormatter stringFromByteCount:(long long)progress.bytesTransferred countStyle:NSByteCountFormatterCountStyleFile];
    NSString *totalStr=[NSByteCountFormatter stringFromByteCount:(long long)progress.totalBytes countStyle:NSByteCountFormatterCountStyleFile];
    NSString *speedStr=(progress.bytesPerSecond>=1024.0)
        ? [NSString stringWithFormat:@"%@/s", [NSByteCountFormatter stringFromByteCount:(long long)progress.bytesPerSecond countStyle:NSByteCountFormatterCountStyleFile]]
        : nil;

    switch(progress.phase) {
    case VIMFileTransferPhaseActive: {
        self.transferHUDIcon.image=[NSImage imageWithSystemSymbolName:@"arrow.down.doc.fill" accessibilityDescription:nil];
        self.transferHUDIcon.contentTintColor=NSColor.controlAccentColor;
        if(progress.totalFiles>1) {
            NSUInteger curIdx=MIN(progress.completedFiles+1,progress.totalFiles);
            self.transferHUDTitle.stringValue=[NSString stringWithFormat:
                VIMLocalized(@"session.copying-files-to-vm-count", @"Copying (%lu/%lu) — %@"),
                (unsigned long)curIdx,(unsigned long)progress.totalFiles,itemName];
        } else {
            self.transferHUDTitle.stringValue=[NSString stringWithFormat:
                VIMLocalized(@"session.copying-file-to-vm", @"Copying to VM — %@"),itemName];
        }
        if(progress.totalBytes>0) {
            if(self.transferHUDProgress.indeterminate) {
                [self.transferHUDProgress stopAnimation:nil];
                self.transferHUDProgress.indeterminate=NO;
            }
            double pct=100.0*(double)progress.bytesTransferred/(double)progress.totalBytes;
            self.transferHUDProgress.doubleValue=MIN(100.0,MAX(0.0,pct));
            self.transferHUDDetail.stringValue=speedStr
                ? [NSString stringWithFormat:@"%@ / %@  •  %@",doneStr,totalStr,speedStr]
                : [NSString stringWithFormat:@"%@ / %@",doneStr,totalStr];
        } else {
            if(!self.transferHUDProgress.indeterminate) {
                self.transferHUDProgress.indeterminate=YES;
                [self.transferHUDProgress startAnimation:nil];
            }
            self.transferHUDDetail.stringValue=VIMLocalized(@"session.transfer-preparing", @"Preparing files…");
        }
        self.transferHUDCancelButton.hidden=NO;
        self.transferHUDCancelButton.enabled=YES;
        break;
    }
    case VIMFileTransferPhaseCanceling: {
        self.transferHUDIcon.image=[NSImage imageWithSystemSymbolName:@"arrow.down.doc.fill" accessibilityDescription:nil];
        self.transferHUDIcon.contentTintColor=NSColor.secondaryLabelColor;
        self.transferHUDTitle.stringValue=VIMLocalized(@"session.canceling-transfer", @"Canceling transfer…");
        self.transferHUDDetail.stringValue=VIMLocalized(@"session.cleaning-up-partial-files", @"Cleaning up partial files in VM…");
        self.transferHUDCancelButton.enabled=NO;
        break;
    }
    case VIMFileTransferPhaseCompleted: {
        self.transferHUDIcon.image=[NSImage imageWithSystemSymbolName:@"checkmark.circle.fill" accessibilityDescription:nil];
        self.transferHUDIcon.contentTintColor=NSColor.systemGreenColor;
        self.transferHUDTitle.stringValue=VIMLocalized(@"session.transfer-complete", @"Copied to VM");
        if(self.transferHUDProgress.indeterminate) {
            [self.transferHUDProgress stopAnimation:nil];
            self.transferHUDProgress.indeterminate=NO;
        }
        self.transferHUDProgress.doubleValue=100.0;
        self.transferHUDDetail.stringValue=speedStr
            ? [NSString stringWithFormat:@"%@  •  %@",totalStr,speedStr]
            : totalStr;
        self.transferHUDCancelButton.hidden=YES;
        break;
    }
    case VIMFileTransferPhaseCanceled: {
        self.transferHUDIcon.image=[NSImage imageWithSystemSymbolName:@"xmark.circle.fill" accessibilityDescription:nil];
        self.transferHUDIcon.contentTintColor=NSColor.secondaryLabelColor;
        self.transferHUDTitle.stringValue=VIMLocalized(@"session.transfer-canceled", @"Transfer canceled");
        self.transferHUDDetail.stringValue=itemName;
        self.transferHUDCancelButton.hidden=YES;
        break;
    }
    case VIMFileTransferPhaseFailed: {
        self.transferHUDIcon.image=[NSImage imageWithSystemSymbolName:@"exclamationmark.triangle.fill" accessibilityDescription:nil];
        self.transferHUDIcon.contentTintColor=NSColor.systemOrangeColor;
        self.transferHUDTitle.stringValue=VIMLocalized(@"session.transfer-failed", @"File transfer interrupted");
        self.transferHUDDetail.stringValue=itemName;
        self.transferHUDCancelButton.hidden=YES;
        break;
    }
    default:
        break;
    }
}
- (void)handleFileTransferProgress:(VIMFileTransferProgress *)progress {
    if(!progress||progress.phase==VIMFileTransferPhaseIdle)return;
    [self.transferHUDHideTimer invalidate];self.transferHUDHideTimer=nil;

    if(progress.phase==VIMFileTransferPhaseActive||progress.phase==VIMFileTransferPhaseCanceling) {
        self.pendingTransferProgress=progress;
        BOOL showImmediately=(self.transferHUD!=nil)||
            (progress.phase==VIMFileTransferPhaseCanceling)||
            (progress.totalBytes>=2ULL*1024ULL*1024ULL);
        if(showImmediately) {
            [self.transferHUDShowTimer invalidate];self.transferHUDShowTimer=nil;
            [self applyFileTransferProgressToHUD:progress];
        } else if(!self.transferHUDShowTimer) {
            __weak VIMSession *weakSelf=self;
            self.transferHUDShowTimer=[NSTimer scheduledTimerWithTimeInterval:0.12 repeats:NO block:^(NSTimer *timer){
                (void)timer;
                VIMSession *session=weakSelf;
                if(!session||!session.pendingTransferProgress)return;
                session.transferHUDShowTimer=nil;
                [session applyFileTransferProgressToHUD:session.pendingTransferProgress];
            }];
        }
        return;
    }

    [self.transferHUDShowTimer invalidate];self.transferHUDShowTimer=nil;
    self.pendingTransferProgress=nil;
    if(!self.transferHUD) {
        /* Tiny sub-120ms transfer finished before HUD needed to appear; skip flicker. */
        if(progress.phase==VIMFileTransferPhaseCompleted||progress.phase==VIMFileTransferPhaseCanceled)return;
    }
    [self applyFileTransferProgressToHUD:progress];
    NSTimeInterval hold=(progress.phase==VIMFileTransferPhaseFailed)?1.6:0.65;
    __weak VIMSession *weakSelf=self;
    self.transferHUDHideTimer=[NSTimer scheduledTimerWithTimeInterval:hold repeats:NO block:^(NSTimer *timer){
        (void)timer;
        [weakSelf removeFileTransferHUD];
    }];
}
- (void)closeSetupNotice:(id)sender {
    self.closedSetupNoticeHeading=self.setupNoticeHeading;
    [self removeSetupNotice];
    [self.window makeFirstResponder:self.displayView];
}
- (void)showSetupNoticeAutomatic:(BOOL)automatic automaticLogin:(BOOL)automaticLogin restarting:(BOOL)restarting {
    NSString *title=automatic?VIMLocalized(@"session.automatic-setup-in-progress", @"Automatic Setup in Progress…"):VIMLocalized(@"session.installing-graphics-drivers", @"Installing Graphics Drivers…");
    NSString *detail;
    if(automatic){
        NSString *waiting=self.machine.preMetalGuest?VIMLocalized(@"session.the-language-selection-screen-is-expected-to-stay-visible-during", @"The language selection screen is expected to stay visible during Automatic Setup."):
            VIMLocalized(@"session.the-first-setup-screen-may-stay-visible-during-automatic-setup", @"The first setup screen may stay visible during Automatic Setup.");
        NSString *restart=automaticLogin?VIMLocalized(@"session.your-virtual-mac-will-restart-and-sign-in-automatically-when", @"Your virtual Mac will restart and sign in automatically when it’s ready."):
            self.machine.preMetalGuest?VIMLocalized(@"session.your-virtual-mac-will-restart-and-sign-in-automatically-this", @"Your virtual Mac will restart and sign in automatically this first time."):
            VIMLocalized(@"session.your-virtual-mac-will-restart-automatically-when-it-s-ready", @"Your virtual Mac will restart automatically when it’s ready. If you see the login screen, sign in with the account you chose.");
        detail=[NSString stringWithFormat:VIMLocalized(@"session.please-do-not-interact-with-setup-assistant-setup-may-take", @"Please do not interact with Setup Assistant. %@\n\n%@ Setup may take up to 30 minutes."),waiting,restart];
    }else{
        detail=restarting?VIMLocalized(@"session.your-virtual-mac-will-restart-to-finish-installing-the-graphics", @"Your virtual Mac will restart to finish installing the graphics drivers. Sign in when it starts again. This may take up to 30 minutes."):
            VIMLocalized(@"session.keep-your-virtual-mac-running-while-the-graphics-drivers-install", @"Keep your virtual Mac running while the graphics drivers install. This may take up to 30 minutes. If a restart is needed, you’ll be asked first.");
    }
    [self showSetupNoticeWithTitle:title detail:detail];
}
- (void)showRecoveryInstallNotice {
    [self showSetupNoticeWithTitle:VIMLocalized(@"session.installing-macos-automatically", @"Installing macOS Automatically…")
        detail:VIMLocalized(@"session.please-do-not-interact-with-macos-utilities-or-the-installer", @"Please do not interact with macOS Utilities or the installer. The macOS installer is running in the background, and the macOS Utilities window may stay visible meanwhile.\n\nYour virtual Mac will restart several times on its own. Installation may take up to 2 hours.")];
}
- (void)showSetupNoticeWithTitle:(NSString *)heading detail:(NSString *)message {
    if(self.previewSetupNotice&&(self.setupNotice||self.closedSetupNoticeHeading))return;
    if([self.closedSetupNoticeHeading isEqualToString:heading]||
       [self.setupNoticeHeading isEqualToString:heading])return;
    [self removeSetupNotice];
    NSView *content=self.window.contentView;
    VIMSetupNoticeView *notice=[VIMSetupNoticeView new];
    notice.wantsLayer=YES;
    notice.layer.shadowColor=NSColor.blackColor.CGColor;
    notice.layer.shadowOpacity=.32;notice.layer.shadowRadius=14;
    notice.layer.shadowOffset=CGSizeMake(0,-5);
    notice.translatesAutoresizingMaskIntoConstraints=NO;
    NSVisualEffectView *material=[NSVisualEffectView new];
    material.material=NSVisualEffectMaterialHUDWindow;
    material.blendingMode=NSVisualEffectBlendingModeWithinWindow;
    material.state=NSVisualEffectStateActive;
    material.wantsLayer=YES;material.layer.cornerRadius=14;material.layer.masksToBounds=YES;
    material.translatesAutoresizingMaskIntoConstraints=NO;
    [notice addSubview:material];
    NSTextField *title=[NSTextField labelWithString:heading];
    title.font=[NSFont systemFontOfSize:15 weight:NSFontWeightSemibold];
    NSImageView *symbol=[NSImageView imageViewWithImage:[NSImage imageWithSystemSymbolName:@"gearshape.fill" accessibilityDescription:nil]];
    symbol.contentTintColor=NSColor.secondaryLabelColor;
    NSStackView *header=[NSStackView stackViewWithViews:@[symbol,title]];
    header.orientation=NSUserInterfaceLayoutOrientationHorizontal;
    header.alignment=NSLayoutAttributeCenterY;header.spacing=7;
    NSTextField *detail=[NSTextField wrappingLabelWithString:message];
    detail.textColor=NSColor.secondaryLabelColor;
    NSProgressIndicator *progress=[NSProgressIndicator new];progress.style=NSProgressIndicatorStyleBar;
    progress.controlSize=NSControlSizeSmall;progress.indeterminate=YES;
    progress.accessibilityLabel=VIMLocalized(@"session.setup-in-progress", @"Setup in progress");
    NSStackView *labels=[NSStackView stackViewWithViews:@[header,progress,detail]];
    labels.orientation=NSUserInterfaceLayoutOrientationVertical;
    labels.alignment=NSLayoutAttributeLeading;labels.spacing=6;
    labels.translatesAutoresizingMaskIntoConstraints=NO;
    NSButton *close=[NSButton buttonWithImage:[NSImage imageWithSystemSymbolName:@"xmark.circle.fill"
        accessibilityDescription:VIMLocalized(@"session.close-setup-notice", @"Close Setup Notice")] target:self action:@selector(closeSetupNotice:)];
    close.bordered=NO;close.toolTip=VIMLocalized(@"session.close-setup-notice", @"Close Setup Notice");
    [close setAccessibilityLabel:VIMLocalized(@"session.close-setup-notice", @"Close Setup Notice")];
    close.translatesAutoresizingMaskIntoConstraints=NO;
    [material addSubview:labels];[material addSubview:close];notice.closeButton=close;
    [content addSubview:notice positioned:NSWindowAbove relativeTo:self.displayView];
    NSLayoutConstraint *preferredWidth=[notice.widthAnchor constraintEqualToConstant:420];
    preferredWidth.priority=NSLayoutPriorityDefaultHigh;
    [NSLayoutConstraint activateConstraints:@[
        preferredWidth,
        [notice.centerXAnchor constraintEqualToAnchor:content.centerXAnchor],
        [notice.bottomAnchor constraintEqualToAnchor:content.bottomAnchor constant:-24],
        [notice.widthAnchor constraintLessThanOrEqualToAnchor:content.widthAnchor constant:-32],
        [material.leadingAnchor constraintEqualToAnchor:notice.leadingAnchor],
        [material.trailingAnchor constraintEqualToAnchor:notice.trailingAnchor],
        [material.topAnchor constraintEqualToAnchor:notice.topAnchor],
        [material.bottomAnchor constraintEqualToAnchor:notice.bottomAnchor],
        [labels.leadingAnchor constraintEqualToAnchor:notice.leadingAnchor constant:20],
        [labels.trailingAnchor constraintEqualToAnchor:close.leadingAnchor constant:-10],
        [labels.topAnchor constraintEqualToAnchor:notice.topAnchor constant:16],
        [labels.bottomAnchor constraintEqualToAnchor:notice.bottomAnchor constant:-16],
        [close.trailingAnchor constraintEqualToAnchor:notice.trailingAnchor constant:-12],
        [close.topAnchor constraintEqualToAnchor:notice.topAnchor constant:10],
        [close.widthAnchor constraintEqualToConstant:24],
        [close.heightAnchor constraintEqualToConstant:24],
        [detail.widthAnchor constraintEqualToAnchor:labels.widthAnchor],
        [progress.widthAnchor constraintEqualToAnchor:labels.widthAnchor]]];
    [progress startAnimation:nil];
    self.setupNotice=notice;self.setupNoticeHeading=heading;
}
- (void)refreshOpenGLSetup {
    self.guestPending=YES;
    __weak VIMSession *weakSelf=self;
    [self.openGLSetup advance:^(NSDictionary *outcome,NSError *error){
        VIMSession *session=weakSelf;if(!session)return;
        session.guestPending=NO;if(!session.task.running||session.shutdownRequested)return;
        if(error){
            [session dismissSetupNotice];
            session.guestStatus.stringValue=error.localizedDescription;
            VIMPresentError(error,session.window);return; // no ambiguous automatic retry
        }
        NSString *phase=outcome[@"Phase"];
        if([phase isEqual:@"credential-required"]){
            [session dismissSetupNotice];
            NSAlert *alert=[NSAlert new];VIMSetInstallerAlertIcon(alert,session.machine.guest);
            alert.messageText=VIMLocalized(@"session.enter-the-virtual-mac-s-password", @"Enter the virtual Mac’s password");
            alert.informativeText=[NSString stringWithFormat:VIMLocalized(@"session.enter-the-password-you-chose-for-in-this-virtual-mac", @"Enter the password you chose for “%@” in this virtual Mac to resume its saved setup. Your existing account won’t be replaced. This password won’t be saved on this Mac."),outcome[@"Username"]?:@""];
            NSSecureTextField *password=[[NSSecureTextField alloc] initWithFrame:NSMakeRect(0,0,280,24)];
            password.placeholderString=VIMLocalized(@"session.virtual-mac-password", @"Virtual Mac password");alert.accessoryView=password;
            [alert addButtonWithTitle:VIMLocalized(@"ui.continue", @"Continue")];[alert addButtonWithTitle:VIMLocalized(@"app.not-now", @"Not Now")];
            alert.window.initialFirstResponder=password;
            session.guestStatus.stringValue=VIMLocalized(@"session.a-password-is-needed-to-resume-setup", @"A password is needed to resume setup");
            VIMPresentAlert(alert,session.window,^(NSModalResponse response){
                NSString *value=response==NSAlertFirstButtonReturn?password.stringValue:nil;
                password.stringValue=@"";
                if(!value||!session.task.running||session.shutdownRequested)return;
                NSError *failure=nil;
                if(![session.openGLSetup providePassword:value error:&failure]){VIMPresentError(failure,session.window);return;}
                [session refreshOpenGLSetup];
            });return;
        }
        if([@[@"unmanaged",@"unsupported",@"setup-unavailable"] containsObject:phase]){
            [session dismissSetupNotice];
            if([phase isEqual:@"setup-unavailable"])
                [session.log writeData:[@"\n[ChimeraVM] Automatic OpenGL setup left the current system unchanged; continuing desktop monitoring.\n" dataUsingEncoding:NSUTF8StringEncoding]];
            session.openGLDesktopMonitoring=YES;[session refreshGuestStatus];return;
        }
        if([phase isEqual:@"recovery"]){
            [session dismissSetupNotice];
            session.guestStatus.stringValue=[NSString stringWithFormat:VIMLocalized(@"ui.installing", @"Installing %@…"),VIMOperatingSystemName(session.machine.guest)];
            // Apple's installer owns the real progress/UI. The next boot
            // creates a new coordinator; no UART polling while copying an OS.
            return;
        }
        if([phase isEqual:@"needs-restart"]){
            if(session.openGLRestartAttempted)return;
            void (^restart)(void)=^{
                if(!session.task.running||session.shutdownRequested)return;
                NSError *failure=nil;
                if(![session.machine prepareOpenGLRestartWithReport:outcome[@"Report"] error:&failure]){
                    [session dismissSetupNotice];
                    VIMPresentError(failure,session.window);return;
                }
                session.openGLRestartAttempted=YES;session.relaunchForGuestReboot=YES;
                [session updateInstallationActivity];
                session.guestStatus.stringValue=VIMLocalized(@"session.finishing-setup-restarting-this-mac", @"Finishing setup — restarting this Mac…");
                if(![outcome[@"ExistingGuestUpdate"] boolValue]){
                    NSDictionary *profile=[NSDictionary dictionaryWithContentsOfURL:
                        [session.machine.URL URLByAppendingPathComponent:@"State/AutomaticSetup.plist"]];
                    [session showSetupNoticeAutomatic:[outcome[@"Automatic"] boolValue]
                        automaticLogin:[(profile[@"AutomaticLogin"]?:@YES) boolValue] restarting:YES];
                }
                [session.guestAgent requestRestartWithCompletion:^(NSError *issue){
                    if(!issue){NSError *saveError=nil;[session.machine recordOpenGLRestartAcknowledged:&saveError];
                        if(saveError)VIMPresentError(saveError,session.window);
                    }else if(session.task.running){
                        [session dismissSetupNotice];
                        session.guestStatus.stringValue=VIMLocalized(@"session.restart-was-not-confirmed-restart-from-the-apple-menu-to", @"Restart was not confirmed. Restart from the Apple menu to continue setup. Your setup records were retained.");
                    }
                }];
            };
            if(VIMGraphicsSetupRestartsAutomatically([outcome[@"Automatic"] boolValue],NSUserDefaults.standardUserDefaults))restart();
            else {
                [session dismissSetupNotice];
                NSAlert *alert=[NSAlert new];VIMSetAppAlertIcon(alert);
                BOOL updated=[outcome[@"ExistingGuestUpdate"] boolValue];
                alert.messageText=updated?VIMLocalized(@"session.restart-to-use-updated-graphics-support", @"Restart to use updated graphics support?"):VIMLocalized(@"session.restart-to-finish-graphics-setup", @"Restart to finish graphics setup?");
                alert.informativeText=updated?VIMLocalized(@"session.graphics-support-has-been-updated-save-any-open-work-then", @"Graphics support has been updated. Save any open work, then restart this Mac to use it."):VIMLocalized(@"session.graphics-support-is-installed-restart-this-mac-to-load-it", @"Graphics support is installed. Restart this Mac to load it. Save any open work first.");
                [alert addButtonWithTitle:VIMLocalized(@"ui.restart", @"Restart")];[alert addButtonWithTitle:VIMLocalized(@"ui.later", @"Later")];
                [alert beginSheetModalForWindow:session.window completionHandler:^(NSModalResponse result){
                    if(result==NSAlertFirstButtonReturn)restart();
                    else if([outcome[@"ExistingGuestUpdate"] boolValue]) {
                        // The installed update waits for a user-approved restart;
                        // retain normal clipboard/status/services in this boot.
                        session.openGLDesktopMonitoring=YES;[session refreshGuestStatus];
                    }
                }];
            }return;
        }
        if([phase isEqual:@"complete"]){
            [session dismissSetupNotice];
            NSError *failure=nil;
            if(![session.machine finishOpenGLSetupWithReport:outcome[@"Report"] error:&failure]){
                VIMPresentError(failure?:VIMSessionError(VIMLocalized(@"session.setup-could-not-yet-be-verified-its-installer-and-recovery", @"Setup could not yet be verified. Its installer and recovery records were retained.")),session.window);return;
            }
            session.completionGuestReport=outcome[@"Report"];
            session.openGLLargeResizeReady=YES;
            session.lastRequestedSize=NSZeroSize;
            [session scheduleResize];
            session.guestStatus.stringValue=VIMLocalized(@"session.graphics-support-is-ready", @"Graphics support is ready");
            [session retireOpenGLSetupDiscWithReport:outcome[@"Report"]];
            [NSNotificationCenter.defaultCenter postNotificationName:@"VIMLibraryChanged" object:nil];
            // The persistent receipt ends setup work for this boot. On a later
            // boot the guest bootstrap checks native files for update repair.
            session.openGLDesktopMonitoring=YES;[session refreshGuestStatus];return;
        }
        session.guestStatus.stringValue=[phase isEqual:@"payload-media-wait"]?VIMLocalized(@"session.waiting-for-the-graphics-update-disc", @"Waiting for the graphics update disc…"):
            [phase isEqual:@"root-volume-wait"]?VIMLocalized(@"session.waiting-for-this-mac-s-startup-disk", @"Waiting for this Mac’s startup disk…"):
            [phase isEqual:@"desktop-wait"]?VIMLocalized(@"session.waiting-for-this-mac-s-desktop", @"Waiting for this Mac’s desktop…"):
            [@[@"desktop-services-wait",@"file-sharing-busy"] containsObject:phase]?VIMLocalized(@"session.finishing-file-sharing-setup", @"Finishing File Sharing setup…"):
            [phase isEqual:@"update-restart-wait"]?VIMLocalized(@"session.restart-this-mac-when-its-system-update-finishes", @"Restart this Mac when its system update finishes…"):
            [phase isEqual:@"account-busy"]?VIMLocalized(@"session.creating-your-mac-account", @"Creating your Mac account…"):
            [phase isEqual:@"restarting"]?VIMLocalized(@"session.restarting-to-finish-setup", @"Restarting to finish setup…"):[NSString stringWithFormat:VIMLocalized(@"ui.starting", @"Starting %@…"),VIMOperatingSystemName(session.machine.guest)];
        [session.guestTimer invalidate];
        session.guestTimer=[NSTimer scheduledTimerWithTimeInterval:15 repeats:NO block:^(NSTimer *timer){[weakSelf refreshGuestStatus];}];
    }];
}
- (void)retireOpenGLSetupDiscWithReport:(NSDictionary *)report {
    if(!self.openGLSetupMediaAttached)return;
    // Only the dedicated configuration-media slot belongs to this flow.
    // The user-controlled CD/DVD drive (including an arbitrary repair disc)
    // is never force-ejected or changed merely because setup has completed.
    NSURL *receipt=[self.machine.URL URLByAppendingPathComponent:@"State/LegacySetupMedia.plist"];
    NSDictionary *owner=[NSDictionary dictionaryWithContentsOfURL:receipt];
    if(![owner[@"MachineIdentifier"] isEqual:self.machine.configuration[@"Identifier"]]||
       ![owner[@"VolumeUUID"] isEqual:report[@"VolumeUUID"]]||![report[@"PixelChecksPassed"] isEqual:@YES])return;
    // XML plist output is native to every supported period guest; Snow's
    // plutil predates JSON conversion. Parse on the host without weakening
    // the owned-media identity and successful-graphics checks below.
    [self.guestAgent runExecutable:@"/usr/bin/plutil" arguments:@[@"-convert",@"xml1",@"-o",@"-",@"/Volumes/VIM Setup/VirtualIntelMac.plist"] timeout:0 completion:^(NSDictionary *result,NSError *error){
        id policy=[NSPropertyListSerialization propertyListWithData:result[@"stdout"]?:NSData.data options:NSPropertyListImmutable format:NULL error:nil];
        if(error||![result[@"exitcode"] isEqual:@0]||![policy isKindOfClass:NSDictionary.class]||
           ![policy[@"MachineIdentifier"] isEqual:owner[@"MachineIdentifier"]]||![policy[@"VolumeUUID"] isEqual:owner[@"VolumeUUID"]])return;
        [self.guestAgent runExecutable:@"/usr/sbin/diskutil" arguments:@[@"eject",@"/Volumes/VIM Setup"] timeout:0 completion:^(NSDictionary *ejected,NSError *failure){
            if(failure||![ejected[@"exitcode"] isEqual:@0])return; // Never force a mounted image.
            [self.control execute:@"eject" arguments:@{@"id":@"opengl-setup-device"} completion:^(id ignored,NSError *unused){if(!unused)self.openGLSetupMediaAttached=NO;}];
        }];
    }];
}
- (BOOL)prepareMavericksSMBForBoot:(NSString *)boot {
    if(![self.machine.guest isEqual:@"mavericks"]||[self.mavericksSMBCheckedBoot isEqual:boot]||
       self.shutdownRequested)return NO;
    self.mavericksSMBCheckedBoot=boot;
    NSURL *tool=[NSBundle.mainBundle.resourceURL URLByAppendingPathComponent:
        @"Runtime/OpenGLGuests/mavericks/mavericks-smb-compat"];
    // Apple's signed allocator, which a fresh guest without developer tools
    // lacks; the tool uses it only for its own codesign children.
    NSURL *allocator=[NSBundle.mainBundle.resourceURL URLByAppendingPathComponent:@"Runtime/GuestTools/codesign_allocate"];
    if(![tool checkResourceIsReachableAndReturnError:nil]||![allocator checkResourceIsReachableAndReturnError:nil])return NO;
    self.guestPending=YES;
    VIMGuestAgent *agent=self.guestAgent;
    __weak VIMSession *weakSelf=self;
    void (^finished)(BOOL)=^(BOOL ok){
        VIMSession *session=weakSelf;
        if(session.guestAgent!=agent||!session.task.running)return;
        session.guestPending=NO;
        if(!ok)[session.log writeData:[@"\n[ChimeraVM] Mavericks File Sharing compatibility could not be applied.\n"
            dataUsingEncoding:NSUTF8StringEncoding]];
        [session refreshGuestStatus];
    };
    [agent stageFiles:@{@"mavericks-smb-compat":tool,@"codesign_allocate":allocator} progress:nil completion:^(NSDictionary *receipt,NSError *issue){
        if(issue||!receipt){finished(NO);return;}
        NSString *program=[receipt[@"Directory"] stringByAppendingPathComponent:@"mavericks-smb-compat"];
        NSString *staged=[receipt[@"Directory"] stringByAppendingPathComponent:@"codesign_allocate"];
        [agent runExecutable:@"/bin/chmod" arguments:@[@"0700",program,staged] timeout:0 completion:^(NSDictionary *mode,NSError *failure){
            if(failure||![mode[@"exitcode"] isEqual:@0]){finished(NO);return;}
            [agent runExecutable:program arguments:@[] timeout:0 completion:^(NSDictionary *reply,NSError *failure){
                finished(!failure&&[reply[@"exitcode"] isEqual:@0]);
            }];
        }];
    }];
    return YES;
}
- (void)finishGuestStatus:(NSDictionary *)report error:(NSError *)error {
    self.guestPending=NO;if(!self.task.running)return;
    NSArray *previousAddresses=self.guestIPAddresses;
    if(!error&&[report[@"ConsoleUID"] isKindOfClass:NSNumber.class]) {
        NSNumber *uid=[report[@"ConsoleUID"] unsignedIntValue]>=501?report[@"ConsoleUID"]:nil;
        if(uid!=self.clipboardUID&&![uid isEqual:self.clipboardUID]) {
            [self.clipboard stop];self.clipboard=nil;self.clipboardConfiguredBoot=nil;
            self.clipboardUID=uid;self.clipboardRetryAfter=nil;
            self.usernameBoot=nil;
            // Preserve an explicitly entered Remote Login account while no
            // console user is known; a fresh valid observation replaces it.
        }
    }
    if(!error&&[report[@"NetworkInterfaces"] isKindOfClass:NSArray.class]) {
        NSMutableArray *addresses=[NSMutableArray new];NSString *mac=VIMNetworkMACAddress(self.machine.configuration);
        for(id interface in report[@"NetworkInterfaces"])if([interface isKindOfClass:NSDictionary.class]&&[interface[@"MACAddress"] isKindOfClass:NSString.class]&&[interface[@"MACAddress"] caseInsensitiveCompare:mac]==NSOrderedSame) {
            for(id address in [interface[@"Addresses"] isKindOfClass:NSArray.class]?interface[@"Addresses"]:@[])
                if(VIMNetworkUsableIPv4(address)&&![addresses containsObject:address])[addresses addObject:address];
        }
        self.guestIPAddresses=addresses;
    } else if(!error&&[report[@"Network"] isKindOfClass:NSDictionary.class]) {
        NSMutableArray *addresses=[NSMutableArray new];
        for(id value in [report[@"Network"] allValues])if([value isKindOfClass:NSDictionary.class]) {
            id list=value[@"Addresses"];
            if([list isKindOfClass:NSArray.class])for(id address in list)
                if(VIMNetworkUsableIPv4(address)&&![addresses containsObject:address])[addresses addObject:address];
        }
        self.guestIPAddresses=addresses;
    }
    if(error)self.guestIPAddresses=nil;
    if(![previousAddresses?:@[] isEqual:self.guestIPAddresses?:@[]])
        [NSNotificationCenter.defaultCenter postNotificationName:@"VIMNetworkChanged" object:self.machine];
    if(self.machine.preMetalGuest){
        NSString *boot=[report[@"BootSessionUUID"] isKindOfClass:NSString.class]?report[@"BootSessionUUID"]:nil;
        BOOL desktop=!error&&[report[@"Guest"] isEqual:self.machine.guest]&&[report[@"DesktopRunning"] isEqual:@YES]&&self.clipboardUID;
        self.guestStatus.stringValue=desktop?[NSString stringWithFormat:@"%@ %@",VIMOperatingSystemName(self.machine.guest),report[@"ProductVersion"]?:@""]:VIMLocalized(@"session.waiting-for-guest-desktop-services", @"Waiting for guest desktop services…");
        if(desktop&&boot.length){
            if([self prepareMavericksSMBForBoot:boot])return;
            NSString *username=report[@"ConsoleUsername"];
            if([username isKindOfClass:NSString.class]&&username.length){
                self.usernameBoot=boot;
                NSString *key=[@"VIMGuestUsername-" stringByAppendingString:self.machine.URL.path];
                BOOL changed=![[NSUserDefaults.standardUserDefaults stringForKey:key] isEqual:username];
                [NSUserDefaults.standardUserDefaults setObject:username forKey:key];
                if(changed)[NSNotificationCenter.defaultCenter postNotificationName:@"VIMLibraryChanged" object:nil];
            }
            self.resizeArmed=YES;
            if(![self.displaySizedBoot isEqual:boot]){self.displaySizedBoot=boot;self.lastRequestedSize=NSZeroSize;[self scheduleResize];}
            [self enforceGuestSleepPolicyForBoot:boot nativeIdleGuard:[report[@"IdleSleepGuardRegistered"] isEqual:@YES]];
            [self updateClipboardForBoot:boot];
        }
        [self.guestTimer invalidate];__weak VIMSession *weakSelf=self;
        self.guestTimer=[NSTimer scheduledTimerWithTimeInterval:desktop?60:15 repeats:NO block:^(NSTimer *timer){[weakSelf refreshGuestStatus];}];
        return; // Desktop evidence never authorizes modern Metal patching.
    }
    if(self.completionGuestReport&&(error||
       ![report[@"BootSessionUUID"] isEqual:self.completionGuestReport[@"BootSessionUUID"]]||
       ![report[@"ProductBuildVersion"] isEqual:self.completionGuestReport[@"ProductBuildVersion"]]||
       ![report[@"VolumeUUID"] isEqual:self.completionGuestReport[@"VolumeUUID"]]||
       ![report[@"InstalledSystemCandidate"] isEqual:@YES]))self.completionGuestReport=nil;
    NSString *message=nil;
    if(error) {
        // A stock guest has no agent until its VirtIO driver/launchd are ready.
        // Keep the framebuffer/input live and retry without rebooting the VM.
        message=error.localizedDescription;
        self.guestStatus.stringValue=VIMLocalized(@"session.waiting-for-macos-guest-services", @"Waiting for macOS guest services…");
    } else if(![report[@"Guest"] isEqual:self.machine.guest]) {
        message=VIMLocalized(@"session.the-guest-version-does-not-match-this-mac-s-configuration", @"The guest version does not match this Mac’s configuration.");
        self.guestStatus.stringValue=message;
    } else {
        NSString *version=[report[@"ProductVersion"] isKindOfClass:NSString.class]?report[@"ProductVersion"]:@"";
        BOOL installed=[report[@"InstalledSystemCandidate"] isEqual:@YES] &&
            [report[@"LiveRoot"] isEqual:@YES] && [report[@"KernelMatchesSystem"] isEqual:@YES];
        self.guestStatus.stringValue=[NSString stringWithFormat:@"%@ %@%@",VIMOperatingSystemName(self.machine.guest),version,installed?@"":VIMLocalized(@"session.setup-in-progress-2", @" — setup in progress")];
        // Evidence only. Never modify InstallerMedia/boot routing here: a live
        // desktop is not proof that the required patch transaction succeeded.
        NSDictionary *record=@{@"ObservedAt":NSDate.date,@"Session":self.runtimeDirectory.lastPathComponent,
            @"Transport":self.guestAgent.transportName,@"PrivilegedAgentVerified":@YES,@"Report":report};
        NSError *saveError=nil;
        NSData *data=[NSPropertyListSerialization dataWithPropertyList:record format:NSPropertyListBinaryFormat_v1_0 options:0 error:&saveError];
        if(data)[data writeToURL:[self.machine.URL URLByAppendingPathComponent:@"State/GuestStatus.plist"] options:NSDataWritingAtomic error:&saveError];
        // The guest can start an update without changing QEMU's run state.
        // Reuse this existing cold status observation, not another poller.
        [self updateInstallationActivity];
        message=saveError?saveError.localizedDescription:self.guestStatus.stringValue;
    }
    self.guestStatus.toolTip=message;
    if(![message isEqual:self.lastGuestMessage]) {
        self.lastGuestMessage=message;
        [self.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] Guest status: %@\n",message] dataUsingEncoding:NSUTF8StringEncoding]];
    }
    [self.guestTimer invalidate];
    if(!error&&!self.shutdownRequested&&!self.preparing&&!self.preparationRequested&&!self.relaunchForGraphics) {
        NSError *nativeError=nil;
        if([self.machine prepareNativeBigSurDisplayWithGuestReport:report error:&nativeError]) {
            [self.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] Installed %@ has native PVG; switching Setup Assistant to accelerated graphics. Guest patches and installer cleanup remain pending.\n",VIMSystemTitleForGuest(self.machine.guest)] dataUsingEncoding:NSUTF8StringEncoding]];
            [self handoffToGraphics];
            self.guestStatus.stringValue=[NSString stringWithFormat:VIMLocalized(@"vimsession.starting-native-graphics-for-setup-assistant", @"Starting native %@ graphics for Setup Assistant…"),VIMSystemTitleForGuest(self.machine.guest)];
            return;
        }
        if(nativeError){self.guestStatus.stringValue=nativeError.localizedDescription;return;}
    }
    if(!error&&self.modernSetup&&!self.modernSetupReportActive&&!self.shutdownRequested&&!self.relaunchForGraphics){
        self.guestPending=YES;NSString *runtime=self.runtimeDirectory;__weak VIMSession *weakSelf=self;
        [self.modernSetup advanceReport:report completion:^(NSDictionary *outcome,NSError *failure){
            VIMSession *session=weakSelf;
            if(!session.task.running||![session.runtimeDirectory isEqual:runtime])return;
            session.guestPending=NO;
            if(failure){[session dismissSetupNotice];session.guestStatus.stringValue=failure.localizedDescription;VIMPresentError(failure,session.window);return;}
            if([outcome[@"Handled"] isEqual:@YES]){
                session.guestStatus.stringValue=outcome[@"Message"]?:VIMLocalized(@"session.installing-macos-2", @"Installing macOS…");
                // Recovery's macOS Utilities stays on screen while startosinstall
                // stages the install behind it. Say so, as Automatic Setup does.
                if([outcome[@"RecoveryInstall"] isEqual:@YES])[session showRecoveryInstallNotice];
                if([outcome[@"Restart"] isEqual:@YES]){
                    [session handoffToGraphics];
                    // First-boot shutdown may wait for native cache/service
                    // work. Keep the one acknowledged handoff pending until
                    // actual exit; do not expire it and dispatch another one.
                    [session.handoffTimer invalidate];session.handoffTimer=nil;
                    session.guestStatus.stringValue=outcome[@"Message"]?:VIMLocalized(@"session.restarting-to-sign-in", @"Restarting to sign in…");
                    return;
                }
                session.guestTimer=[NSTimer scheduledTimerWithTimeInterval:15 repeats:NO block:^(NSTimer *timer){[weakSelf refreshGuestStatus];}];
            }else{
                [session dismissSetupNotice];
                session.modernSetupReportActive=YES;[session finishGuestStatus:report error:nil];session.modernSetupReportActive=NO;
            }
        }];return;
    }
    NSString *boot=[report[@"BootSessionUUID"] isKindOfClass:NSString.class]?report[@"BootSessionUUID"]:nil;
    BOOL priorBootPolicy=[VIMGuestBootPolicy readyAtURL:[self.machine.URL URLByAppendingPathComponent:@"State/BootPolicy.plist"]
        guest:self.machine.guest identifier:self.machine.configuration[@"Identifier"]];
    if(!error&&boot.length&&![boot isEqual:self.bootPolicyCheckedBoot]&&
       [report[@"InstalledSystemCandidate"] isEqual:@YES]&&([report[@"DesktopRunning"] isEqual:@YES]||priorBootPolicy)&&
       [report[@"LiveRoot"] isEqual:@YES]&&[report[@"KernelMatchesSystem"] isEqual:@YES]&&
       [report[@"Guest"] isEqual:self.machine.guest]&&
       ![NSProcessInfo.processInfo.arguments containsObject:@"--guest-efi"]) {
        // Before graphics preparation's normal restart, publish/verify the
        // one guest preference needed by identity-preserving boot firmware.
        // A previously verified, same-volume guest may be checked before the
        // desktop: the missing preference can itself prevent WindowServer.
        // Existing guests are not restarted behind the user's back.
        self.bootPolicyCheckedBoot=boot;self.bootPolicyPending=YES;
        self.guestStatus.stringValue=VIMLocalized(@"session.preparing-guest-privacy-compatibility", @"Preparing guest privacy compatibility…");
        NSString *runtime=self.runtimeDirectory;__weak VIMSession *weakSelf=self;
        [VIMGuestBootPolicy prepareWithAgent:self.guestAgent report:report identifier:self.machine.configuration[@"Identifier"]
            journal:[self.machine.URL URLByAppendingPathComponent:@"State/BootPolicy.plist"]
            tools:[NSBundle.mainBundle.resourceURL URLByAppendingPathComponent:@"Runtime/GuestTools"]
            completion:^(BOOL ready,NSError *failure){
                VIMSession *session=weakSelf;if(!session.task.running||![session.runtimeDirectory isEqual:runtime])return;
                session.bootPolicyPending=NO;
                NSString *message=ready?VIMLocalized(@"session.guest-privacy-compatibility-verified", @"Guest privacy compatibility verified."):failure.localizedDescription;
                [session.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] Boot policy: %@\n",message?:@"Verification did not finish; legacy boot retained."] dataUsingEncoding:NSUTF8StringEncoding]];
                NSDictionary *policy=[NSDictionary dictionaryWithContentsOfURL:[session.machine.URL URLByAppendingPathComponent:@"State/BootPolicy.plist"]];
                if(ready&&![report[@"DesktopRunning"] isEqual:@YES]&&
                   [policy[@"RecoveryBootSessionUUID"] isEqual:boot]&&
                   [policy[@"Result"][@"Changed"] isEqual:@YES]) {
                    // amfid/WindowServer may already have cached the earlier
                    // policy. Restart only a known repaired, pre-desktop boot;
                    // use the normal shutdown handoff, never a hard reset.
                    [session handoffToGraphics];
                    session.guestStatus.stringValue=VIMLocalized(@"session.guest-compatibility-restored-restarting-this-mac", @"Guest compatibility restored — restarting this Mac…");
                    return;
                }
                // Collect a fresh boot/build identity after the operation,
                // never feed a stale report back into installation admission.
                [session refreshGuestStatus];
            }];
        return;
    }
    if(!error&&boot.length&&![boot isEqual:self.mojaveAppPolicyBoot]&&
       [self.machine.guest isEqual:@"mojave"]&&[report[@"Guest"] isEqual:@"mojave"]&&
       [report[@"DesktopRunning"] isEqual:@YES]&&[report[@"LiveRoot"] isEqual:@YES]&&
       [report[@"InstalledSystemCandidate"] isEqual:@YES]&&!self.preparing&&!self.preparationRequested) {
        // Retire old per-app root-layer workarounds once per installed boot,
        // for both OpenGL choices. This does not install drivers or caches.
        self.mojaveAppPolicyBoot=boot;self.guestPending=YES;
        NSString *runtime=self.runtimeDirectory;__weak VIMSession *weakSelf=self;
        NSURL *tool=[NSBundle.mainBundle.resourceURL URLByAppendingPathComponent:@"Runtime/GuestTools/guest-install"];
        [self.guestAgent runTemporaryTool:tool arguments:@[@"--remove-app-layer-overrides"] completion:^(NSDictionary *result,NSError *failure){
            VIMSession *session=weakSelf;
            if(!session.task.running||![session.runtimeDirectory isEqual:runtime])return;
            session.guestPending=NO;
            NSString *message=failure.localizedDescription?:[[NSString alloc] initWithData:
                result[[result[@"exitcode"] isEqual:@0]?@"stdout":@"stderr"]?:NSData.data encoding:NSUTF8StringEncoding];
            [session.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] Mojave app preferences: %@\n",message?:@"No result returned."] dataUsingEncoding:NSUTF8StringEncoding]];
            [session refreshGuestStatus];
        }];return;
    }
    if(!error&&boot.length&&[report[@"DesktopRunning"] isEqual:@YES]&&![boot isEqual:self.displaySizedBoot]) {
        // Guest preferences can restore a saved 1× mode after the initial
        // connection. Reassert the current window's backing size once at login.
        self.displaySizedBoot=boot;self.lastRequestedSize=NSZeroSize;[self scheduleResize];
    }
    if(!error&&!self.repairRequested&&!self.preparationRequested&&[self verifyHostAssemblyGraphicsWithReport:report])return;
    if(!error)[self enforceGuestSleepPolicyForBoot:boot nativeIdleGuard:[report[@"IdleSleepGuardRegistered"] isEqual:@YES]];
    // Reserve initial graphics staging before ancillary display/clipboard
    // helpers can acquire the same agent's transfer owner. Big Sur already
    // has native PVG at this first desktop, unlike unaccelerated older guests.
    if(!error&&!self.preparationRequested&&!self.repairRequested) {
        NSError *claimError=nil;
        if([self.machine claimAutomaticInstallationWithGuestReport:report error:&claimError]) {
            self.preparationRequested=YES;self.installationRequested=YES;self.automaticInstallation=YES;
            [self.log writeData:[@"\n[ChimeraVM] macOS setup completed; beginning initial graphics installation.\n" dataUsingEncoding:NSUTF8StringEncoding]];
        } else if(claimError)self.guestStatus.stringValue=claimError.localizedDescription;
    }
    if(!error&&boot.length&&[report[@"SetupComplete"] isEqual:@YES])
        [self updateBridgeForBoot:boot displayPowerOnly:YES];
    if(!error&&boot.length&&self.clipboardUID&&[report[@"DesktopRunning"] isEqual:@YES]&&![boot isEqual:self.usernameBoot]) {
        // Remote Login needs the guest account's short name. Learn it from the
        // signed-in console user once per boot/session; invalidate it when
        // the console owner changes. Settings still asks before first login.
        self.usernameBoot=boot;
        NSNumber *expectedUID=self.clipboardUID;NSString *runtime=self.runtimeDirectory;
        __weak VIMSession *weakSelf=self;
        [self.guestAgent runExecutable:@"/usr/bin/stat" arguments:@[@"-f",@"%u %Su",@"/dev/console"] timeout:15 completion:^(NSDictionary *result,NSError *failure){
            VIMSession *session=weakSelf;
            if(!session.task.running||![session.runtimeDirectory isEqual:runtime]||
               ![session.usernameBoot isEqual:boot]||![session.clipboardUID isEqual:expectedUID])return;
            NSString *text=[[NSString alloc] initWithData:result[@"stdout"]?:NSData.data encoding:NSUTF8StringEncoding];
            NSArray *fields=[[text stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] componentsSeparatedByString:@" "];
            if(failure||![result[@"exitcode"] isEqual:@0]||fields.count!=2||[fields[0] integerValue]<501||
               [fields[0] longLongValue]!=expectedUID.unsignedIntValue||![fields[1] length]) {
                session.usernameBoot=nil;return;
            }
            [NSUserDefaults.standardUserDefaults setObject:fields[1] forKey:[@"VIMGuestUsername-" stringByAppendingString:session.machine.URL.path]];
            session.clipboardUID=@([fields[0] intValue]);[session updateClipboardForBoot:boot];
        }];
    }
    NSURL *installJournal=[self.machine.URL URLByAppendingPathComponent:@"State/GuestInstallation.plist"];
    if(self.explicitRepair&&self.repairRequested&&!error&&![report[@"DesktopRunning"] isEqual:@YES])
        self.verifiedUpdateRepair=[self.machine canRepairUpdatedSystemWithGuestReport:report error:nil];
    if(!error&&!self.repairRequested&&!self.preparationRequested) {
        NSError *claimError=nil;
        if([self.machine claimAutomaticUpdateRepairWithGuestReport:report error:&claimError]) {
            self.repairRequested=YES;self.verifiedUpdateRepair=YES;
            [self.log writeData:[@"\n[ChimeraVM] Guest macOS build changed; beginning graphics repair from the updated system files.\n" dataUsingEncoding:NSUTF8StringEncoding]];
        } else if(claimError) {
            self.guestStatus.stringValue=claimError.localizedDescription;
            [self.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] Automatic update repair: %@\n",claimError.localizedDescription] dataUsingEncoding:NSUTF8StringEncoding]];
        }
    }
    if(self.repairRequested&&!error&&([report[@"DesktopRunning"] isEqual:@YES]||self.verifiedUpdateRepair)&&
       [report[@"InstalledSystemCandidate"] isEqual:@YES]&&[report[@"Guest"] isEqual:self.machine.guest]) {
        self.repairRequested=NO;self.preparing=YES;self.completionGuestReport=nil;
        void (^beginRepair)(NSError *)=^(NSError *failure){
            self.preparing=NO;
            if(failure){self.guestStatus.stringValue=failure.localizedDescription;VIMPresentError(failure,self.window);return;}
            if(!self.task.running)return;
            self.reconciledBoot=nil;self.preparationRequested=YES;self.installationRequested=YES;
            [self refreshGuestStatus];
        };
        // Imported development VMs may predate transactional installation.
        // A missing receipt is not a malformed receipt: create a new fully
        // backed-up transaction, without inventing a successful old outcome.
        // Existing records must still pass reconciliation before any repair.
        if([NSFileManager.defaultManager fileExistsAtPath:installJournal.path]) {
            self.repairArchivePending=YES;
            NSDictionary *updated=[self.machine canRepairUpdatedSystemWithGuestReport:report error:nil]?report:nil;
            [VIMGuestInstallation checkForRepairWithAgent:self.guestAgent journal:installJournal updatedSystem:updated completion:beginRepair];
        }
        else beginRepair(nil);
        return;
    }
    if(!error&&!self.preparationRequested&&boot.length&&
       (![boot isEqual:self.reconciledBoot]||self.reconciliationAttempts<3)&&
       [report[@"DesktopRunning"] isEqual:@YES]&&
       [report[@"InstalledSystemCandidate"] isEqual:@YES]&&[report[@"Guest"] isEqual:self.machine.guest]&&
       [NSFileManager.defaultManager fileExistsAtPath:installJournal.path]) {
        if(![boot isEqual:self.reconciledBoot])self.reconciliationAttempts=0;
        self.reconciliationAttempts++;
        self.preparing=YES;self.reconciledBoot=boot;self.completionGuestReport=nil;
        NSDictionary *prior=[NSDictionary dictionaryWithContentsOfURL:installJournal];
        BOOL changed=![prior[@"GuestResult"][@"BootSessionUUID"] isEqual:boot];
        __weak VIMSession *weakSession=self;
        [VIMGuestInstallation reconcileWithAgent:self.guestAgent journal:installJournal verifyAfterReboot:changed
            completion:^(NSDictionary *result,NSError *failure) {
                VIMSession *session=weakSession;if(!session)return;session.preparing=NO;
                if(!session.task.running)return;
                BOOL verified=!failure&&[result[@"VerifiedAfterReboot"] isEqual:@YES]&&
                    [result[@"BootSessionUUID"] isEqual:boot];
                BOOL rolledBack=!failure&&[result[@"Phase"] isEqual:@"rolled-back"];
                // Desktop availability can precede Metal readiness. Permit at
                // most three read-only checks per boot, separated by the normal
                // 60-second timer. Never repeat installation or relax hashes.
                if(verified||rolledBack)session.reconciliationAttempts=3;
                // A verification can lift the display limit (private window
                // tiles); size the guest again now rather than at a resize.
                if(verified) {
                    CGFloat limit=session.machine.guestDisplayMaxWidth;
                    [session.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] Display: widest guest display %@\n",
                        limit?[NSString stringWithFormat:@"%.0f pixels",limit]:@"unlimited"] dataUsingEncoding:NSUTF8StringEncoding]];
                    session.lastRequestedSize=NSZeroSize;[session scheduleResize];
                }
                if(verified&&session.machine.configuration[@"InstallerMedia"]) {
                    session.completionGuestReport=report;
                    // The owned backend remains open until shutdown/cleanup,
                    // but its installer volumes need not stay on the desktop.
                    [session ejectInstallerVolumes:@[@"/Volumes/macOS Base System",@"/Volumes/Install macOS Mojave",@"/Volumes/Install macOS Catalina",@"/Volumes/Install macOS Big Sur"]];
                }
                NSString *message=failure.localizedDescription?:(verified?
                    VIMLocalized(@"session.graphics-verified-installer-cleanup-will-finish-when-this-mac-shuts", @"Graphics verified — installer cleanup will finish when this Mac shuts down"):
                    (rolledBack?VIMLocalized(@"vimsession.the-original-system-files-were-restored", @"The original system files were restored."):
                     [result[@"Phase"] isEqual:@"awaiting-reboot"]?VIMLocalized(@"session.installation-status-recovered-restart-required-for-graphics-verification", @"Installation status recovered — restart required for graphics verification"):
                     [NSString stringWithFormat:VIMLocalized(@"session.installation-status", @"Installation status: %@"),result[@"Phase"]?:@"unknown"]));
                session.guestStatus.stringValue=message;
                [session.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] Reconciliation: %@\n",message] dataUsingEncoding:NSUTF8StringEncoding]];
                // Console discovery may have completed while this read-only
                // check held preparing=YES. Resume clipboard provisioning now,
                // not at the next minute-long desktop status refresh. Do not
                // let a stale callback configure another boot's GUI session.
                if([session.reconciledBoot isEqual:boot]){
                    [session updateClipboardForBoot:boot];
                    [session restoreDisplaySelectionForBoot:boot];
                }
                // Rollback cannot become GPU-ready by waiting. Re-enter the
                // normal selection policy once; its per-boot attempt flag
                // prevents a failed preparation from turning into a retry loop.
                session.guestTimer=[NSTimer scheduledTimerWithTimeInterval:rolledBack?0:60 repeats:NO block:^(NSTimer *timer){[weakSession refreshGuestStatus];}];
            }];
        return;
    }
    if(!error&&!self.mojaveOpenGLSelectionChecked&&!self.preparationRequested&&!self.repairRequested&&
       !self.shutdownRequested&&[self.machine.guest isEqual:@"mojave"]) {
        NSURL *state=[self.machine.URL URLByAppendingPathComponent:@"State"];
        VIMMojaveOpenGLDecision decision=VIMMojaveOpenGLSelection(self.machine.passthroughOpenGLEnabled,report,
            [NSDictionary dictionaryWithContentsOfURL:installJournal],
            [NSDictionary dictionaryWithContentsOfURL:[state URLByAppendingPathComponent:@"GuestPreparation.plist"]],
            [NSDictionary dictionaryWithContentsOfURL:[state URLByAppendingPathComponent:@"HostAssembly.plist"]]);
        if(decision!=VIMMojaveOpenGLWait)self.mojaveOpenGLSelectionChecked=YES;
        if(decision==VIMMojaveOpenGLPrepare) {
            // Migrate pre-selector installations once. Subsequent renderer
            // changes only add/remove the PCI endpoint at the next launch.
            self.repairRequested=YES;self.explicitRepair=YES;
            [self.log writeData:[@"\n[ChimeraVM] Installing Mojave boot-time OpenGL selection support.\n" dataUsingEncoding:NSUTF8StringEncoding]];
            [self refreshGuestStatus];return;
        }
    }
    if(self.preparationRequested&&!error&&([report[@"DesktopRunning"] isEqual:@YES]||self.verifiedUpdateRepair)&&[report[@"InstalledSystemCandidate"] isEqual:@YES]&&
       [report[@"Guest"] isEqual:self.machine.guest]) {
        self.preparationRequested=NO;self.preparing=YES;
        self.window.subtitle=VIMLocalized(@"session.finishing-setup", @"Finishing setup…");
        NSURL *runtime=[NSBundle.mainBundle.resourceURL URLByAppendingPathComponent:@"Runtime"];
        __weak VIMSession *weakSession=self;
        [VIMGuestPreparation prepareWithAgent:self.guestAgent report:report runtime:runtime
            journal:[self.machine.URL URLByAppendingPathComponent:@"State/GuestPreparation.plist"] control:self.control
            allowHeadlessRepair:self.verifiedUpdateRepair&&![report[@"DesktopRunning"] isEqual:@YES]
            progress:^(NSString *progress){
                VIMSession *current=weakSession;current.guestStatus.stringValue=progress;
                if(current.verifiedUpdateRepair&&![report[@"DesktopRunning"] isEqual:@YES]) {
                    current.displayView.displaySleeping=YES;current.statePanel.hidden=NO;current.stateAction.hidden=YES;
                    current.stateLabel.stringValue=[progress stringByAppendingString:VIMLocalized(@"session.keep-this-mac-running-while-graphics-support-is-restored", @"\nKeep this Mac running while graphics support is restored.")];
                }
            }
            completion:^(NSDictionary *receipt,NSError *failure) {
                VIMSession *session=weakSession;if(!session)return;session.preparing=NO;session.window.subtitle=@"";
                if(!session.task.running)return;
                session.guestProgress=[VIMGuestProgress progressWithAgent:session.guestAgent receipt:receipt[@"GuestProgress"]];
                BOOL install=session.installationRequested;session.installationRequested=NO;
                if(install&&!failure) {
                    session.preparing=YES;session.guestStatus.stringValue=VIMLocalized(@"session.installing-graphics-support-do-not-shut-down-this-mac", @"Installing graphics support — do not shut down this Mac…");
                    session.window.subtitle=VIMLocalized(@"session.installing-graphics-drivers", @"Installing Graphics Drivers…");
                    // The visible guest setup app already owns progress on an
                    // installed desktop. Keep the host notice for unattended/
                    // headless setup, not as a second panel over that app.
                    BOOL guestShowsProgress=[report[@"DesktopRunning"] isEqual:@YES]&&session.guestProgress!=nil;
                    if(guestShowsProgress&&!session.previewSetupNotice)[session dismissSetupNotice];
                    else if(!session.verifiedUpdateRepair)
                        [session showSetupNoticeAutomatic:NO automaticLogin:NO restarting:NO];
                    void (^applyPrepared)(NSError *)=^(NSError *archiveError){
                    if(archiveError) {
                        [session dismissSetupNotice];
                        session.preparing=NO;session.window.subtitle=@"";session.guestStatus.stringValue=archiveError.localizedDescription;
                        [session.guestProgress updateMode:@"failed" fraction:0 message:VIMLocalized(@"session.the-previous-installation-record-could-not-be-preserved-nothing-was", @"The previous installation record could not be preserved. Nothing was installed.") completion:nil];
                        VIMPresentError(archiveError,session.window);return;
                    }
                    [VIMGuestInstallation applyWithAgent:session.guestAgent preparation:receipt
                        journal:[session.machine.URL URLByAppendingPathComponent:@"State/GuestInstallation.plist"]
                        completion:^(NSDictionary *outcome,NSError *installError) {
                            VIMSession *current=weakSession;if(!current)return;current.preparing=NO;current.window.subtitle=@"";
                            [current dismissSetupNotice];
                            NSString *result=installError.localizedDescription?:VIMLocalized(@"session.graphics-files-installed-restart-required-for-verification", @"Graphics files installed — restart required for verification");
                            current.guestStatus.stringValue=result;
                            if(installError) {
                                BOOL restored=[outcome[@"Phase"] isEqual:@"rolled-back"];
                                [current.guestProgress updateMode:restored?@"failed":@"working" fraction:restored?0:-1
                                    message:restored?VIMLocalized(@"session.setup-couldn-t-finish-the-original-system-files-were-restored", @"Setup couldn’t finish. The original system files were restored."):VIMLocalized(@"session.setup-status-couldn-t-be-confirmed-keep-this-mac-running", @"Setup status couldn’t be confirmed. Keep this Mac running and check Session Details in the ChimeraVM app.")
                                    completion:nil];
                            }
                            [current.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] Installation: %@\n",result] dataUsingEncoding:NSUTF8StringEncoding]];
                            current.reconciledBoot=nil;
                            if(!installError&&current.task.running&&
                               [outcome[@"Phase"] isEqual:@"awaiting-reboot"]&&[outcome[@"RebootRequired"] isEqual:@YES]&&
                               !current.machine.requiresInstallerDisplay) {
                                if(current.verifiedUpdateRepair&&![report[@"DesktopRunning"] isEqual:@YES]){[current handoffToGraphics];return;}
                                [current offerGraphicsRestart];return;
                            }
                            current.guestTimer=[NSTimer scheduledTimerWithTimeInterval:60 repeats:NO block:^(NSTimer *timer){[weakSession refreshGuestStatus];}];
                            // No unconditional reboot: uncertain outcomes and
                            // rollback must never be mistaken for success.
                        }];
                    };
                    // Keep the prior valid display handoff until preparation
                    // succeeds. Otherwise a staging-only failure incorrectly
                    // turns the next boot back into an unaccelerated installer.
                    if(session.repairArchivePending) {
                        session.repairArchivePending=NO;
                        [VIMGuestInstallation archiveForRepairWithAgent:session.guestAgent
                            journal:[session.machine.URL URLByAppendingPathComponent:@"State/GuestInstallation.plist"]
                            updatedSystem:([session.machine canRepairUpdatedSystemWithGuestReport:report error:nil]?report:nil) completion:applyPrepared];
                    } else applyPrepared(nil);
                    return;
                }
                NSString *message=failure.localizedDescription?:VIMLocalized(@"session.guest-files-prepared-installation-pending", @"Guest files prepared — installation pending");
                session.guestStatus.stringValue=message;
                if(!failure)[session.guestProgress updateMode:@"complete" fraction:1 message:VIMLocalized(@"session.support-files-are-prepared-no-system-files-were-installed", @"Support files are prepared. No system files were installed.") completion:nil];
                [session.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] Preparation: %@\n",message] dataUsingEncoding:NSUTF8StringEncoding]];
                // Explicit request runs once. No automatic retry of uncertain writes.
                session.guestTimer=[NSTimer scheduledTimerWithTimeInterval:60 repeats:NO block:^(NSTimer *timer){[weakSession refreshGuestStatus];}];
            }];
        return;
    }
    __weak VIMSession *weakSelf=self;
    if(!error&&[report[@"DesktopRunning"] isEqual:@YES]) {
        [self updateClipboardForBoot:boot];
        [self restoreDisplaySelectionForBoot:boot];
    }
    self.guestTimer=[NSTimer scheduledTimerWithTimeInterval:(error||self.preparationRequested||![report[@"DesktopRunning"] isEqual:@YES]||(!self.guestIPAddresses.count&&self.networkLinkConnected))?15:60 repeats:NO block:^(NSTimer *timer){
        [weakSelf refreshGuestStatus];
    }];
}
- (void)restoreDisplaySelectionForBoot:(NSString *)boot {
    // Updating the PVG panel's pixel size does not select macOS's logical
    //1x/2x mode. Reassert the saved selection once after login, using the same
    // console helper as the menu. Never poll or run a guest tool per resize.
    if(!boot.length||[boot isEqual:self.displaySelectedBoot]||
       self.displayPolicyRestartRequired||
       self.displaySelectionRetryAfter.timeIntervalSinceNow>0||
       !(self.machine.hasPublishedGuestGraphics||self.hostAssemblyDisplayBootstrap)||!self.clipboardUID||
       self.preparing||self.preparationRequested||self.repairRequested||
       self.guestPending||self.clipboardPending||self.bootPolicyPending||
       self.displayModePending||self.shutdownRequested)return;
    NSString *runtime=self.runtimeDirectory;self.displaySelectedBoot=boot;
    void (^selected)(NSDictionary *,NSError *)=^(NSDictionary *observed,NSError *failure){
        if(!self.task.running||![runtime isEqual:self.runtimeDirectory])return;
        if(failure) {
            self.displaySelectedBoot=nil;
            // Retry only through the ordinary cold readiness pass. A slow TCG
            // hot-plug must not become an immediate status/selection loop.
            self.displaySelectionRetryAfter=[NSDate dateWithTimeIntervalSinceNow:60];
            [self.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] Initial display selection pending: %@\n",failure.localizedDescription] dataUsingEncoding:NSUTF8StringEncoding]];
        } else self.displaySelectionRetryAfter=nil;
    };
    [self applyDisplayMode:self.displayMode completion:^(NSDictionary *observed,NSError *failure){
        if(!self.task.running||![runtime isEqual:self.runtimeDirectory])return;
        // Big Sur's first login may need another WindowServer lifetime before
        // its newly prepared native Retina policy exposes2x modes. Select the
        // real available1x mode instead of indefinitely blocking the first
        // desktop's graphics verification/download cleanup behind that policy.
        // The normal selector verifies geometry and saves More Space, so the
        // menu reflects the actual mode. A later explicit Retina choice stays
        // available; no guest restart, driver reinstall or cache rebuild here.
        if(failure&&self.hostAssemblyDisplayBootstrap&&self.displayPolicyRestartRequired&&
           [self.displayMode isEqual:@"retina"]) {
            [self.log writeData:[@"\n[ChimeraVM] Initial Big Sur display: selecting available More Space mode until Retina modes are ready.\n" dataUsingEncoding:NSUTF8StringEncoding]];
            [self applyDisplayMode:@"space" completion:selected];
        } else selected(observed,failure);
    }];
}
- (void)flushInputWaitingForPointer {
    NSArray<dispatch_block_t> *waiting=self.inputWaitingForPointer;
    self.inputWaitingForPointer=nil;
    for(dispatch_block_t sendInput in waiting)sendInput();
}
- (void)retirePointerSelection {
    self.inputGeneration++;
    self.statusPending=NO;
    self.pointerDeviceSynced=NO;
    [self flushInputWaitingForPointer];
}
- (void)dispatchInputEvents:(NSArray<NSDictionary *> *)dispatchEvents
                   observer:(void (^)(CFTimeInterval,NSError *))observer
                       done:(void (^)(void))done {
    if(!self.task.running||self.isPaused){if(done)done();return;}
    __weak VIMSession *weakSelf=self;
    void (^sendInput)(void)=^{
        VIMSession *session=weakSelf;
        if(!session||!session.task.running||session.isPaused){if(done)done();return;}
        CFTimeInterval inputQueued=observer?CACurrentMediaTime():0;
        [session.control execute:@"input-send-event" arguments:@{@"events":dispatchEvents} completion:^(id result,NSError *error){
            if(observer)observer(inputQueued,error);
            BOOL suppressPausedErr=(session.isPaused||session.pauseTransitionPending)&&
                [error.localizedDescription localizedCaseInsensitiveContainsString:@"VM not running"];
            if(error && session.task.running && !suppressPausedErr)session.status.stringValue=error.localizedDescription;
            if(done)done();
        }];
    };
    // Until selection finishes, keep later events (especially the
    // matching button-up) behind the first press on the main thread.
    if(self.inputWaitingForPointer) {
        [self.inputWaitingForPointer addObject:sendInput];
        return;
    }
    // Guest USB PnP can activate usb-mouse after usb-tablet, stealing
    // button events. Ensure the active pointer matches the current mode
    // before delivering the first click after boot.
    if(!self.pointerDeviceSynced&&[self supportsRelativeMouse]&&!self.displayView.relativeMouseMode) {
        for(NSDictionary *event in dispatchEvents) {
            if(![event[@"type"] isEqual:@"btn"]||![event[@"data"][@"down"] boolValue])continue;
            self.pointerDeviceSynced=YES;
            self.inputWaitingForPointer=[NSMutableArray arrayWithObject:sendInput];
            [self selectPointerDeviceWithCompletion:^{[weakSelf flushInputWaitingForPointer];}];
            return;
        }
    }
    sendInput();
}
- (void)updateInputCoalescerInterval {
    if(!self.inputCoalescer)return;
    // Keep 250 Hz (4 ms) motion dispatch independent of host display refresh rate.
    self.inputCoalescer.minDispatchInterval=0.004;
}
- (VIMInputCoalescer *)ensureInputCoalescer {
    if(!self.inputCoalescer) {
        VIMInputCoalescer *coalescer=[VIMInputCoalescer new];
        self.inputCoalescer=coalescer;
        [self updateInputCoalescerInterval];
        __weak VIMSession *weakSelf=self;
        coalescer.dispatchHandler=^(NSArray<NSDictionary *> *dispatchEvents,void (^done)(void)){
            VIMSession *session=weakSelf;
            if(!session){done();return;}
            [session dispatchInputEvents:dispatchEvents observer:nil done:done];
        };
    }
    return self.inputCoalescer;
}
- (void)installInputHandler {
    __weak VIMSession *weakSelf=self;
    VIMInputCoalescer *coalescer=[self ensureInputCoalescer];
    self.displayView.inputHandler=^(NSArray *events){
        VIMSession *session=weakSelf;
        if(!session||!session.task.running||session.inputCoalescer!=coalescer||session.isPaused||session.pauseTransitionPending||session.expressInputLocked)return;
        if(session.firmwareBootTimer) {
            for(NSDictionary *ev in events) {
                NSString *type=ev[@"type"];
                if([type isEqual:@"key"]||[type isEqual:@"btn"]) {
                    [session stopBootMenuKeyInjection];
                    break;
                }
            }
        }
        if([session.lastRunState isEqual:@"suspended"]) {
            if(session.wakePending)return;
            session.wakePending=YES;
            [session.control execute:@"system_wakeup" arguments:@{} completion:^(id result,NSError *error){
                VIMSession *s=weakSelf;if(!s)return;
                s.wakePending=NO;
                if(!error) {
                    s.lastRunState=nil;
                    [s.displayView releasePressedKeys];
                    [s refreshRunState];
                } else s.status.stringValue=error.localizedDescription;
            }];
            return;
        }
        NSUInteger trim=session.machine.windowsGuest?0:session.tabletTrim;
        if(trim) {
            // IOHIDEventDriver splits its removal percentage between both
            // ends of the tablet range. An installed override may be zero.
            NSMutableArray *calibrated=nil;
            const int64_t maximum=32767,inset=maximum*trim/200,span=maximum-2*inset;
            for(NSUInteger index=0;index<events.count;index++) {
                NSDictionary *event=events[index],*data=event[@"data"];
                NSNumber *value=data[@"value"];NSString *axis=data[@"axis"];
                if(![event[@"type"] isEqual:@"abs"]||
                   (![@"x" isEqual:axis]&&![@"y" isEqual:axis])||
                   ![value isKindOfClass:NSNumber.class]||value.longLongValue<0||value.longLongValue>maximum)continue;
                if(!calibrated)calibrated=[events mutableCopy];
                NSMutableDictionary *mapped=[data mutableCopy];
                mapped[@"value"]=@(inset+(value.longLongValue*span+maximum/2)/maximum);
                calibrated[index]=@{@"type":@"abs",@"data":mapped};
            }
            if(calibrated)events=calibrated;
        }
        void (^observer)(CFTimeInterval,NSError *)=session.displayView.diagnosticInputObserver;
        if(observer) {
            // Preserve 1:1 immediate dispatch for diagnostic input observers
            // without coalescing, delay, or coordinate skew.
            [coalescer flushNow];
            [session dispatchInputEvents:events observer:observer done:nil];
            return;
        }
        [coalescer enqueueEvents:events];
    };
}
- (void)applyRunState:(NSString *)state {
    if(![state isKindOfClass:NSString.class]||!state.length)return;
    self.runStateQueryFailed=NO;
    self.lastRunState=state;
    if(self.isPaused&&!self.pauseTransitionPending) {
        // QEMU can also stop independently of the toolbar. Retire any
        // unsubmitted batches while paused, before a subsequent RESUME.
        [self retirePointerSelection];
        [self.inputCoalescer flushNow];
    }
    [self updateInstallationActivity];
    self.displayView.displaySleeping=[@[@"suspended",@"shutdown"] containsObject:state];
    self.statePanel.hidden=YES;
    self.stateAction.hidden=YES;
    NSDictionary *labels=@{@"running":VIMLocalized(@"session.running", @"Running"),@"paused":VIMLocalized(@"session.paused", @"Paused"),@"io-error":VIMLocalized(@"session.paused-a-disk-operation-failed", @"Paused: a disk operation failed"),
        @"guest-panicked":VIMLocalized(@"session.the-guest-reported-a-kernel-panic", @"The guest reported a kernel panic"),@"internal-error":VIMLocalized(@"session.stopped-an-internal-emulator-error", @"Stopped: an internal emulator error"),
        @"shutdown":VIMLocalized(@"session.guest-shut-down", @"Guest shut down"),@"suspended":VIMLocalized(@"session.sleeping", @"Sleeping"),@"prelaunch":VIMLocalized(@"session.starting", @"Starting…"),@"watchdog":VIMLocalized(@"session.paused-guest-watchdog-expired", @"Paused: guest watchdog expired")};
    self.status.stringValue=labels[state]?:[NSString stringWithFormat:VIMLocalized(@"session.guest-state", @"Guest state: %@"),state];
    if(!self.preparing) {
        self.window.subtitle=[state isEqual:@"paused"]?VIMLocalized(@"session.paused", @"Paused"):@"";
    }
    if([@[@"io-error",@"guest-panicked",@"internal-error",@"watchdog"] containsObject:state]) {
        self.displayView.displaySleeping=YES;self.statePanel.hidden=NO;
        self.stateLabel.stringValue=[self.status.stringValue stringByAppendingString:VIMLocalized(@"session.open-controls-session-details-for-more-information", @". Open Controls → Session Details for more information.")];
    }
    [self updatePauseToolbarItem];
    [self.performanceMonitor noteSessionStateChanged];
    [NSNotificationCenter.defaultCenter postNotificationName:@"VIMLibraryChanged" object:nil];
}
- (void)refreshRunState {
    if(self.statusPending||self.pauseTransitionPending||!self.task.running)return;
    self.statusPending=YES;
    NSUInteger generation=self.inputGeneration;
    __weak VIMSession *weakSelf=self;
    [self.control execute:@"query-status" arguments:@{} completion:^(id result,NSError *error){
        VIMSession *session=weakSelf;
        if(generation!=session.inputGeneration)return;
        session.statusPending=NO;
        if(!session.task.running)return;
        if(error){session.runStateQueryFailed=YES;session.status.stringValue=error.localizedDescription;return;}
        NSString *state=[result isKindOfClass:NSDictionary.class]?result[@"status"]:nil;
        if(![state isKindOfClass:NSString.class]||([state isEqual:session.lastRunState]&&!session.runStateQueryFailed))return;
        // Restore the visible status after a transient control timeout even if
        // the VM stayed running throughout it. Preserve the last known sleep
        // state while disconnected so input can still request a wakeup.
        [session applyRunState:state];
        NSData *line=[[NSString stringWithFormat:@"\n[ChimeraVM] QEMU state: %@\n",state] dataUsingEncoding:NSUTF8StringEncoding];
        [session.log writeData:line];
    }];
}
- (void)offerGraphicsRestart {
    if(VIMGraphicsSetupRestartsAutomatically(NO,NSUserDefaults.standardUserDefaults)){
        [self handoffToGraphics];return;
    }
    if(self.guestProgress) {
        self.preparing=YES;
        __weak VIMSession *weakSelf=self;
        [self.guestProgress updateMode:@"restart" fraction:1 message:VIMLocalized(@"session.graphics-support-is-installed-restart-your-virtual-mac-to-activate", @"Graphics support is installed. Restart your virtual Mac to activate it.") completion:^(NSError *error){
            VIMSession *session=weakSelf;if(!session.task.running)return;
            if(error){session.preparing=NO;[session offerHostGraphicsRestart];return;}
            [session.guestProgress waitForRestartChoice:^(NSString *choice,NSError *failure){
                VIMSession *current=weakSelf;if(!current.task.running)return;current.preparing=NO;
                if(failure){current.guestStatus.stringValue=failure.localizedDescription;[current offerHostGraphicsRestart];return;}
                [current.guestProgress updateMode:@"close" fraction:1 message:@"" completion:^(NSError *closeError){
                    if([choice isEqual:@"restart"])[current handoffToGraphics];
                    else {
                        current.guestStatus.stringValue=VIMLocalized(@"session.graphics-support-installed-restart-when-you-re-ready-to-finish", @"Graphics support installed. Restart when you’re ready to finish setup.");
                        current.guestTimer=[NSTimer scheduledTimerWithTimeInterval:60 repeats:NO block:^(NSTimer *timer){[weakSelf refreshGuestStatus];}];
                    }
                }];
            }];
        }];return;
    }
    [self offerHostGraphicsRestart];
}
- (void)offerHostGraphicsRestart {
    if(VIMGraphicsSetupRestartsAutomatically(NO,NSUserDefaults.standardUserDefaults)){
        [self handoffToGraphics];return;
    }
    NSAlert *alert=[NSAlert new];alert.messageText=VIMLocalized(@"session.restart-to-finish-graphics-setup", @"Restart to finish graphics setup?");
    alert.informativeText=VIMLocalized(@"session.graphics-support-has-been-installed-save-your-work-before-restarting", @"Graphics support has been installed. Save your work before restarting this virtual Mac. You can also shut down and open it again later.");
    [alert addButtonWithTitle:VIMLocalized(@"session.restart-now", @"Restart Now")];[alert addButtonWithTitle:VIMLocalized(@"ui.later", @"Later")];
    VIMSetInstallerAlertIcon(alert,self.machine.guest);
    [alert beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(response==NSAlertFirstButtonReturn&&self.task.running)[self handoffToGraphics];
        else self.guestStatus.stringValue=VIMLocalized(@"session.graphics-support-installed-restart-when-you-re-ready-to-finish", @"Graphics support installed. Restart when you’re ready to finish setup.");
    }];
}
- (void)handoffToGraphics {
    // A late installation/status callback must not override an explicit user
    // shutdown/close or revive an emulator that has already stopped.
    if(self.shutdownRequested||self.closeAfterShutdown||self.relaunchForGraphics||!self.task.running)return;
    self.automaticInstallation=NO;self.relaunchForGraphics=YES;
    self.guestStatus.stringValue=VIMLocalized(@"session.graphics-support-installed-restarting-this-mac", @"Graphics support installed — restarting this Mac…");
    __weak VIMSession *weakSelf=self;
    // Changing emulated display hardware needs a new QEMU process, not an
    // in-guest reboot. Never force termination if macOS cannot shut down.
    self.handoffTimer=[NSTimer scheduledTimerWithTimeInterval:180 repeats:NO block:^(NSTimer *timer){
        VIMSession *session=weakSelf;
        // A TCG guest can still be finalizing its startup files. Elapsed
        // time is not a failed shutdown: keep waiting for the normal exit.
        if(session.task.running&&session.relaunchForGraphics)
            session.guestStatus.stringValue=VIMLocalized(@"session.macos-is-still-shutting-down-this-mac-will-restart-when", @"macOS is still shutting down. This Mac will restart when it’s ready.");
    }];
    [self.guestAgent runExecutable:@"/sbin/shutdown" arguments:@[@"-h",@"now"] timeout:20
        completion:^(NSDictionary *result,NSError *error){
            // The transport normally disappears during shutdown. Only a
            // definite command failure cancels the handoff immediately.
            VIMSession *session=weakSelf;
            if(session.task.running&&!error&&result&&![result[@"exitcode"] isEqual:@0]) {
                session.relaunchForGraphics=NO;[session.handoffTimer invalidate];
                session.guestStatus.stringValue=VIMLocalized(@"session.automatic-shutdown-failed-shut-down-this-mac-then-open-it", @"Automatic shutdown failed. Shut down this Mac, then open it again to finish setup.");
                [session refreshGuestStatus];
            }
        }];
}
static NSMutableSet<NSString *> *VIMActiveVMwareToolsDownloads(void) {
    static NSMutableSet<NSString *> *active=nil;
    static dispatch_once_t once;
    dispatch_once(&once,^{active=[NSMutableSet set];});
    return active;
}
static BOOL VIMFileIdentity(NSString *path, uint64_t *outDev, uint64_t *outIno) {
    if(outDev)*outDev=0;
    if(outIno)*outIno=0;
    if(!path.length)return NO;
    struct stat st;
    if(stat(path.fileSystemRepresentation,&st)!=0)return NO;
    if(outDev)*outDev=(uint64_t)st.st_dev;
    if(outIno)*outIno=(uint64_t)st.st_ino;
    return YES;
}
static NSMutableSet<NSString *> *VIMActiveVirtIOGPUDriverBuilds(void) {
    static NSMutableSet<NSString *> *active=nil;
    static dispatch_once_t once;
    dispatch_once(&once,^{active=[NSMutableSet set];});
    return active;
}
static NSString *VIMVMwareToolsCacheDirectory(void) {
    return [NSHomeDirectory() stringByAppendingPathComponent:@"Library/Application Support/Virtual Intel Mac/GuestTools"];
}
static BOOL VIMIsValidLocalISOFile(NSString *path) {
    if(!path.length)return NO;
    BOOL isDir=NO;
    NSFileManager *fm=NSFileManager.defaultManager;
    if(![fm fileExistsAtPath:path isDirectory:&isDir]||isDir)return NO;
    NSDictionary *attrs=[fm attributesOfItemAtPath:path error:nil];
    return [attrs fileSize]>=(1024ULL*1024ULL);
}
static NSString *VIMWindowsVMwareToolsISOPathForGuest(NSString *guest,NSString *arch) {
    if(!VIMIsWindowsGuest(guest))return nil;
    NSDictionary<NSString *,NSString *> *spec=VIMVMwareToolsSpecForGuest(guest,arch);
    NSString *filename=spec[@"filename"];
    NSString *prefix=spec[@"prefix"];
    NSString *bundleDir=[NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:@"Runtime/GuestTools"];
    NSString *cacheDir=VIMVMwareToolsCacheDirectory();
    NSString *downloadsDir=[NSHomeDirectory() stringByAppendingPathComponent:@"Downloads"];
    NSArray<NSString *> *exactCandidates=@[
        [bundleDir stringByAppendingPathComponent:filename],
        [cacheDir stringByAppendingPathComponent:filename],
        [downloadsDir stringByAppendingPathComponent:filename]
    ];
    for(NSString *cand in exactCandidates) {
        if(VIMIsValidLocalISOFile(cand))return cand.stringByResolvingSymlinksInPath;
    }
    if(prefix.length) {
        NSFileManager *fm=NSFileManager.defaultManager;
        for(NSString *dir in @[bundleDir,cacheDir,downloadsDir]) {
            NSArray<NSString *> *entries=[[fm contentsOfDirectoryAtPath:dir error:nil]
                sortedArrayUsingSelector:@selector(localizedStandardCompare:)];
            for(NSString *name in entries.reverseObjectEnumerator) {
                if([name hasPrefix:prefix]&&[[name pathExtension].lowercaseString isEqual:@"iso"]&&
                   [name rangeOfString:@"-arm-" options:NSCaseInsensitiveSearch].location==NSNotFound) {
                    NSString *full=[dir stringByAppendingPathComponent:name];
                    if(VIMIsValidLocalISOFile(full))return full.stringByResolvingSymlinksInPath;
                }
            }
        }
    }
    return nil;
}
- (BOOL)validateMenuItem:(NSMenuItem *)item {
    if(item.action==@selector(startAgain:)){item.state=self.task.running?NSControlStateValueOn:NSControlStateValueOff;return !self.task.running;}
    if(item.action==@selector(resetMachine:))return self.task.running&&!self.forceResetRequested;
    if(item.action==@selector(bootToUEFIFirmware:)) {
        BOOL supported=self.supportsFirmwareBootMenu;
        item.hidden=!supported;
        if(!supported)return NO;
        if(self.supportsSeaBIOSBootMenu) {
            item.title=self.task.running?
                VIMLocalized(@"menu.restart-to-bios-boot-menu", @"Restart to BIOS Boot Menu…"):
                VIMLocalized(@"menu.start-to-bios-boot-menu", @"Start to BIOS Boot Menu");
        } else {
            item.title=self.task.running?
                VIMLocalized(@"menu.restart-to-uefi-firmware", @"Restart to UEFI Firmware…"):
                VIMLocalized(@"menu.start-to-uefi-firmware", @"Start to UEFI Firmware");
        }
        return !self.forceResetRequested&&!self.preparing;
    }
    if(item.action==@selector(restartToBIOSBootMenu:)) {
        item.title=self.task.running?VIMLocalized(@"session.restart-to-bios-boot-menu", @"Restart to BIOS Boot Menu…"):VIMLocalized(@"menu.start-to-bios-boot-menu", @"Start to BIOS Boot Menu…");
        return !self.expressInputLocked&&self.machine.windowsGuest&&!self.networkStarting&&!self.forceResetRequested&&!self.preparing;
    }
    if(item.action==@selector(retryWindowsSharedFolders:)) {
        if(!self.machine.windowsGuest||!self.task.running||self.windowsSharesSyncInFlight)return NO;
        if([[self effectiveSharedFolderTransport] isEqual:@"virtiofs"])return self.windowsAgent.isConnected;
        return self.windowsAgent.isConnected&&self.networkLinkConnected&&[VIMNetworkMode(self.machine.configuration) isEqual:@"shared"];
    }
    if(item.action==@selector(revealSharedFolderFromMenu:)) {
        return [item.representedObject isKindOfClass:NSString.class]&&[NSFileManager.defaultManager fileExistsAtPath:item.representedObject];
    }
    if(item.action==@selector(addSharedFolderQuickAction:)) {
        return self.machine.windowsGuest;
    }
    if(item.action==@selector(takeScreenshot:))return self.task.running&&!self.preparing;
    if(item.action==@selector(sendForceQuitKey:)||item.action==@selector(sendMenuShortcut:))return !self.expressInputLocked&&self.task.running&&!self.preparing&&!self.isPaused&&!self.pauseTransitionPending;
    if([@[@"undo:",@"cut:",@"copy:",@"paste:",@"selectAll:"] containsObject:NSStringFromSelector(item.action)])return !self.expressInputLocked&&self.task.running&&!self.isPaused&&!self.pauseTransitionPending;
    if(item.action==@selector(shutdown:))return self.task.running&&self.shutdownButton.enabled&&!self.preparing&&!self.startupCoordinationPending&&!self.shutdownRequested;
    if(item.action==@selector(forceStop:))return self.task.running;
    if(item.action==@selector(togglePause:)) {
        BOOL paused=self.isPaused;
        item.title=paused?VIMLocalized(@"menu.resume", @"Resume"):VIMLocalized(@"menu.pause", @"Pause");
        item.image=VIMSystemSymbolImage(paused?@"play.fill":@"pause.fill",item.title);
        item.state=paused?NSControlStateValueOn:NSControlStateValueOff;
        return self.task.running&&!self.preparing&&!self.startupCoordinationPending&&!self.shutdownRequested&&!self.forceResetRequested&&!self.pauseTransitionPending;
    }
    if(item.action==@selector(pauseMachine:)) {
        return self.task.running&&!self.isPaused&&!self.preparing&&!self.startupCoordinationPending&&!self.shutdownRequested&&!self.forceResetRequested&&!self.pauseTransitionPending;
    }
    if(item.action==@selector(resumeMachine:)) {
        return self.task.running&&self.isPaused&&!self.preparing&&!self.startupCoordinationPending&&!self.shutdownRequested&&!self.forceResetRequested&&!self.pauseTransitionPending;
    }
    if(item.action==@selector(toggleUSBDevice:))return self.task.running&&self.shutdownButton.enabled;
    if(item.action==@selector(copyGuestIPAddress:))return self.task.running&&self.networkLinkConnected&&[self.guestIPAddresses containsObject:item.representedObject];
    if(item.action==@selector(ejectOpticalMedia:)) {
        NSUInteger slot=[item.representedObject unsignedIntegerValue];
        if(self.expressInputLocked&&slot==0)return NO;
        return !self.mediaChangePending&&[self.class imageRecordForMachine:self.machine slot:slot]!=nil;
    }
    if(item.action==@selector(installWindowsVMwareTools:)||item.action==@selector(insertXPWindowsVMwareToolsISO:)) {
        NSString *guest=self.machine.guest;
        NSString *arch=self.windowsRuntimeArchitecture?:VIMKnownWindowsArchitecture(guest,self.machine.configuration);
        NSString *dlKey=VIMVMwareToolsSpecForGuest(guest,arch)[@"filename"]?:@"";
        return VIMIsWindowsGuest(guest)&&!self.mediaChangePending&&![VIMActiveVMwareToolsDownloads() containsObject:dlKey];
    }
    if(item.action==@selector(installWindowsVirtIOGPUDrivers:)) {
        NSString *pkgSub=VIMVirtIOGPUPackageSubdirForGuest(self.machine.guest);
        NSString *arch=self.windowsRuntimeArchitecture?:VIMKnownWindowsArchitecture(self.machine.guest,self.machine.configuration);
        return pkgSub.length&&![arch isEqual:@"x86"]&&!self.mediaChangePending&&![VIMActiveVirtIOGPUDriverBuilds() containsObject:pkgSub];
    }
    if(item.action==@selector(changeRetinaMode:)) {
        item.state=[self.displayMode isEqual:@[@"space",@"retina",@"scaled"][item.tag]]?NSControlStateValueOn:NSControlStateValueOff;
        return !self.displayModePending&&(item.tag!=1||self.supportsRetinaDisplay);
    }
    if(item.action==@selector(toggleWindowsAutoFit:)) {
        item.state=self.dynamicResolutionEnabled?NSControlStateValueOn:NSControlStateValueOff;
        return self.machine.windowsGuest;
    }
    if(item.action==@selector(toggleWindowsRetinaMode:)) {
        item.state=self.windowsRetinaEnabled?NSControlStateValueOn:NSControlStateValueOff;
        return self.machine.windowsGuest&&!VIMIsXPWindowsGuest(self.machine.guest);
    }
    if(item.action==@selector(toggleWindowsAutoDisplayScaling:)) {
        item.state=self.windowsAutoDisplayScalingEnabled?NSControlStateValueOn:NSControlStateValueOff;
        return self.windowsSupportsDisplayScaling&&self.windowsRetinaEnabled;
    }
    if(item.action==@selector(changeDisplayScalingFilter:)) {
        item.state=[self.displayScalingFilter isEqual:item.representedObject]?NSControlStateValueOn:NSControlStateValueOff;
        return YES;
    }
    if(item.action==@selector(changeDisplayRefreshRate:)) {
        item.state=[self.displayRefreshRate isEqual:item.representedObject]?NSControlStateValueOn:NSControlStateValueOff;
        return self.machine.windowsGuest;
    }
    if(item.action==@selector(toggleDynamicResolution:)) {
        item.state=self.dynamicResolutionEnabled?NSControlStateValueOn:NSControlStateValueOff;
        return self.machine.windowsGuest;
    }
    if(item.action==@selector(resetToRecommendedWindowSize:)) {
        return self.window!=nil&&!(self.window.styleMask&NSWindowStyleMaskFullScreen);
    }
    if(item.action==@selector(togglePerformanceHUD:))return VIMPerformanceHUDEnabled()&&self.task.running&&!self.preparing;
    if(item.action==@selector(showSnapshots:))return VIMSnapshotsEnabled();
    if(item.action==@selector(showGuestDiagnostics:))return YES;
    BOOL idle=self.task.running&&!self.preparing&&!self.preparationRequested&&!self.guestPending&&!self.relaunchForGraphics;
    BOOL recorded=[NSFileManager.defaultManager fileExistsAtPath:[self.machine.URL URLByAppendingPathComponent:@"State/GuestInstallation.plist"].path];
    if(item.action==@selector(checkGraphicsSetup:))return idle&&recorded;
    if(item.action==@selector(finishGraphicsSetup:))return idle&&VIMIsModernGuest(self.machine.guest);
    if(item.action==@selector(downloadApps:)||item.action==@selector(showSSHSettings:))return !self.machine.windowsGuest;
    if(item.action==@selector(showSharingSettings:))return YES;
    if(item.action==@selector(installGuestTools:))return self.machine.windowsGuest&&self.task.running&&!self.preparing;
    return YES;
}
- (void)menuWillOpen:(NSMenu *)menu {
    [self.displayView releasePressedKeys];
    // Toolbar menus can be opened without AppKit requesting menuNeedsUpdate.
    // Enumerate metadata at opening, just like the menu-bar Devices submenu.
    [self menuNeedsUpdate:menu];
}
- (void)ejectInstallerVolumes:(NSArray<NSString *> *)volumes {
    if(!volumes.count||!self.task.running||!self.completionGuestReport)return;
    NSString *volume=volumes.firstObject;
    __weak VIMSession *weakSelf=self;
    // Resolve and check the mounted installer before ejecting. A physical USB
    // volume with the same name must never be mistaken for our QEMU media.
    [self.guestAgent runExecutable:@"/usr/sbin/diskutil" arguments:@[@"info",@"-plist",volume] timeout:15 completion:^(NSDictionary *result,NSError *error){
        NSDictionary *info=(!error&&[result[@"exitcode"] isEqual:@0])?[NSPropertyListSerialization propertyListWithData:result[@"stdout"] options:0 format:NULL error:nil]:nil;
        NSArray *remaining=[volumes subarrayWithRange:NSMakeRange(1,volumes.count-1)];
        NSString *media=info[@"MediaName"];
        BOOL installer=[info[@"MountPoint"] isEqual:volume]&&[media isKindOfClass:NSString.class]&&[media hasPrefix:@"QEMU "];
        if(!installer){[weakSelf ejectInstallerVolumes:remaining];return;}
        [weakSelf.guestAgent runExecutable:@"/usr/sbin/diskutil" arguments:@[@"eject",volume] timeout:30 completion:^(NSDictionary *ignored,NSError *issue){
            // Never force/retry an uncertain guest eject; stopped-VM cleanup
            // remains authoritative for releasing/deleting the owned ISO.
            [weakSelf ejectInstallerVolumes:remaining];
        }];
    }];
}
- (NSMenu *)deviceMenuForKind:(NSString *)kind {
    VIMLiveDeviceMenu *menu=[[VIMLiveDeviceMenu alloc] initWithTitle:VIMLocalizedLabel([kind isEqual:@"USB"]?VIMUSBMenuTitle:kind)];menu.deviceKind=kind;menu.delegate=self;
    if([kind isEqual:@"USB"])[self populateUSBMenu:menu];else [self populateDeviceMenu:menu];return menu;
}
- (NSMenuItem *)addDeviceItem:(NSString *)title action:(SEL)action toMenu:(NSMenu *)menu {
    NSMenuItem *item=[menu addItemWithTitle:title action:action keyEquivalent:@""];item.target=self;return item;
}
- (void)refreshAudioChoices {
    if(self.audioChoicesPending)return;self.audioChoicesPending=YES;
    __weak VIMSession *weakSelf=self;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{
        NSArray *outputs=VIMHostAudioDevices(NO),*inputs=VIMHostAudioDevices(YES);
        dispatch_async(dispatch_get_main_queue(),^{weakSelf.audioOutputChoices=outputs;weakSelf.audioInputChoices=inputs;weakSelf.audioChoicesPending=NO;});
    });
}
- (void)populateDeviceMenu:(NSMenu *)menu {
    NSString *kind=[menu isKindOfClass:VIMLiveDeviceMenu.class]?((VIMLiveDeviceMenu *)menu).deviceKind:menu.identifier;
    NSString *toolbarTitle=ToolbarMenuTitle(menu);
    [menu removeAllItems];WithToolbarMenuTitle(menu,toolbarTitle);NSDictionary *config=self.machine.editableConfiguration;
    if([kind isEqual:@"CD/DVD"]) {
        NSArray *images=[VIMSession connectedImagesForMachine:self.machine];
        if(!images.count)[self addDeviceItem:VIMLocalized(@"session.no-images-connected", @"No Images Connected") action:nil toMenu:menu].enabled=NO;
        for(NSDictionary *image in images) {
            NSString *path=image[@"Path"];NSNumber *slot=image[@"Slot"];
            if(images.count==1) {
                [self addDeviceItem:path.lastPathComponent action:nil toMenu:menu].enabled=NO;
                [self addDeviceItem:VIMLocalized(@"ui.disconnect", @"Disconnect") action:@selector(ejectOpticalMedia:) toMenu:menu].representedObject=slot;
            } else {
                NSMenuItem *item=[self addDeviceItem:[NSString stringWithFormat:VIMLocalized(@"ui.disconnect.named", @"Disconnect “%@”"),path.lastPathComponent] action:@selector(ejectOpticalMedia:) toMenu:menu];
                item.representedObject=slot;item.image=[NSImage imageWithSystemSymbolName:@"opticaldisc" accessibilityDescription:nil];
            }
        }
        if(VIMIsWindowsGuest(self.machine.guest)) {
            NSString *arch=self.windowsRuntimeArchitecture?:VIMKnownWindowsArchitecture(self.machine.guest,self.machine.configuration);
            NSString *toolsISO=VIMWindowsVMwareToolsISOPathForGuest(self.machine.guest,arch);
            NSString *dlKey=VIMVMwareToolsSpecForGuest(self.machine.guest,arch)[@"filename"]?:@"";
            BOOL downloading=[VIMActiveVMwareToolsDownloads() containsObject:dlKey];
            NSString *currentSlot0=[VIMSession connectedOpticalMediaForMachine:self.machine];
            BOOL toolsInserted=toolsISO.length&&currentSlot0.length&&
                [currentSlot0.stringByResolvingSymlinksInPath isEqual:toolsISO.stringByResolvingSymlinksInPath];
            [menu addItem:NSMenuItem.separatorItem];
            NSString *title=downloading
                ?VIMLocalized(@"session.downloading-vmware-tools", @"Downloading VMware Tools…")
                :VIMLocalized(@"session.install-vmware-tools", @"Install VMware Tools");
            NSMenuItem *toolsItem=[self addDeviceItem:title action:@selector(installWindowsVMwareTools:) toMenu:menu];
            toolsItem.image=[NSImage imageWithSystemSymbolName:@"wrench.and.screwdriver" accessibilityDescription:nil];
            toolsItem.state=toolsInserted?NSControlStateValueOn:NSControlStateValueOff;
            NSString *pkgSub=VIMVirtIOGPUPackageSubdirForGuest(self.machine.guest);
            if(pkgSub.length&&![arch isEqual:@"x86"]) {
                NSString *driverISO=VIMVirtIOGPUDriverISOPath(pkgSub,nil);
                BOOL building=[VIMActiveVirtIOGPUDriverBuilds() containsObject:pkgSub];
                uint64_t diskDev=0,diskIno=0;
                BOOL samePath=driverISO.length&&currentSlot0.length&&
                    [currentSlot0.stringByResolvingSymlinksInPath isEqual:driverISO.stringByResolvingSymlinksInPath];
                BOOL driverInserted=samePath;
                if(samePath&&self.task.running) {
                    BOOL gotID=VIMFileIdentity(driverISO.stringByResolvingSymlinksInPath,&diskDev,&diskIno);
                    driverInserted=gotID&&self.insertedMediaDev==diskDev&&self.insertedMediaInode==diskIno;
                }
                NSString *driverTitle=building
                    ?VIMLocalized(@"session.preparing-virtio-gpu-drivers", @"Preparing VirtIO GPU Drivers…")
                    :VIMLocalized(@"session.install-virtio-gpu-drivers", @"Install VirtIO GPU Drivers");
                NSMenuItem *driverItem=[self addDeviceItem:driverTitle action:@selector(installWindowsVirtIOGPUDrivers:) toMenu:menu];
                driverItem.image=[NSImage imageWithSystemSymbolName:@"display" accessibilityDescription:nil];
                driverItem.state=driverInserted?NSControlStateValueOn:NSControlStateValueOff;
            }
        }
        if(images.count<VIMImageSlotCount){[menu addItem:NSMenuItem.separatorItem];[self addDeviceItem:VIMLocalized(@"settings.connect-image", @"Connect Image…") action:@selector(chooseOpticalMedia:) toMenu:menu];}
        [menu addItem:NSMenuItem.separatorItem];[self addDeviceItem:VIMLocalized(@"library.configure", @"Configure…") action:@selector(showOpticalSettings:) toMenu:menu];return;
    }
    if([kind isEqual:@"Network"]) {
        BOOL connected=self.task.running?self.networkLinkConnected:(!config[@"NetworkConnected"]||[config[@"NetworkConnected"] boolValue]);
        NSString *mode=VIMNetworkMode(self.task.running?self.machine.configuration:config);
        NSMenuItem *off=[self addDeviceItem:VIMLocalized(@"ui.disconnect", @"Disconnect") action:@selector(changeNetworkConnection:) toMenu:menu];off.tag=0;off.state=connected?NSControlStateValueOff:NSControlStateValueOn;
        [menu addItem:NSMenuItem.separatorItem];
        NSArray *modes=@[@"shared",@"host",@"bridged"],*titles=@[VIMLocalized(@"settings.shared-network-recommended", @"Shared Network (Recommended)"),VIMLocalized(@"settings.host-only-network", @"Host-Only Network"),VIMLocalized(@"settings.bridged-network", @"Bridged Network")];
        for(NSUInteger i=0;i<modes.count;i++) {
            NSMenuItem *item=[self addDeviceItem:titles[i] action:@selector(changeNetworkConnection:) toMenu:menu];item.tag=i+1;
            item.state=connected&&[mode isEqual:modes[i]]?NSControlStateValueOn:NSControlStateValueOff;
        }
        if(self.task.running&&connected&&self.guestIPAddresses.count) {
            [menu addItem:NSMenuItem.separatorItem];[self addDeviceItem:VIMLocalized(@"session.ip-addresses", @"IP Addresses:") action:nil toMenu:menu].enabled=NO;
            for(NSString *address in self.guestIPAddresses)
                [self addDeviceItem:address action:@selector(copyGuestIPAddress:) toMenu:menu].representedObject=address;
        }
        [menu addItem:NSMenuItem.separatorItem];[self addDeviceItem:VIMLocalized(@"library.configure", @"Configure…") action:@selector(showNetworkSettings:) toMenu:menu];return;
    }
    if([kind isEqual:@"Sound Output"]||[kind isEqual:@"Microphone"]) {
        BOOL input=[kind isEqual:@"Microphone"];NSString *selected=VIMAudioSelection(config,input);
        NSMutableArray *choices=[NSMutableArray arrayWithArray:@[@{@"Name":VIMLocalized(@"app.default", @"Default"),@"UID":@"default"}]];
        [choices addObjectsFromArray:(input?self.audioInputChoices:self.audioOutputChoices)?:@[]];
        for(NSDictionary *choice in choices) {
            NSMenuItem *item=[self addDeviceItem:choice[@"Name"] action:@selector(changeAudioChoice:) toMenu:menu];item.representedObject=@{@"Input":@(input),@"UID":choice[@"UID"]};item.state=[selected isEqual:choice[@"UID"]]?NSControlStateValueOn:NSControlStateValueOff;
        }
        [menu addItem:NSMenuItem.separatorItem];
        NSMenuItem *off=[self addDeviceItem:VIMLocalized(@"settings.disconnected", @"Disconnected") action:@selector(changeAudioChoice:) toMenu:menu];
        off.representedObject=@{@"Input":@(input),@"UID":@"disabled"};off.state=[selected isEqual:@"disabled"]?NSControlStateValueOn:NSControlStateValueOff;
        [self refreshAudioChoices];return;
    }
    if([kind isEqual:@"Sharing"]) {
        if(!self.machine.windowsGuest) {
            [self addDeviceItem:VIMLocalized(@"menu.file-sharing", @"File Sharing…") action:@selector(showSharingSettings:) toMenu:menu];
            [self addDeviceItem:VIMLocalized(@"menu.remote-login", @"Remote Login…") action:@selector(showSSHSettings:) toMenu:menu];
            return;
        }
        NSString *netMode=VIMNetworkMode(self.task.running?self.machine.configuration:config);
        BOOL isSharedNet=[netMode isEqual:@"shared"];
        NSArray *folders=VIMActiveWindowsShares(config);
        NSString *vfsState=[self effectiveVirtioFSState];
        NSString *transport=[self effectiveSharedFolderTransport];
        BOOL usingVirtioFS=[transport isEqual:@"virtiofs"];
        NSString *statusTitle=nil;
        NSString *statusSymbol=nil;
        if(self.task.running&&usingVirtioFS) {
            if([vfsState isEqual:@"active"]) {
                NSString *drive=self.windowsAgent.mountedDrive.length?self.windowsAgent.mountedDrive:@"Z:";
                statusTitle=folders.count==1
                    ?[NSString stringWithFormat:VIMLocalized(@"session.sharing.mounted-virtiofs-one", @"Mounted as %@ (1 folder · VirtIO-FS)"),drive]
                    :[NSString stringWithFormat:VIMLocalized(@"session.sharing.mounted-virtiofs-many", @"Mounted as %@ (%lu folders · VirtIO-FS)"),drive,(unsigned long)folders.count];
                statusSymbol=@"externaldrive.connected.to.line.below";
            } else if([vfsState isEqual:@"idle"]) {
                statusTitle=VIMLocalized(@"session.sharing.no-folders", @"No Shared Folders Configured");
            } else {
                statusTitle=VIMLocalized(@"session.sharing.starting-virtiofs", @"Starting Shared Folders…");
                statusSymbol=@"clock";
            }
        } else if(self.task.running&&[transport isEqual:@"none"]) {
            NSString *reason=[self effectiveVirtioFSReason];
            if([reason isEqual:@"missing-kb4474419"]) {
                statusTitle=VIMLocalized(@"session.sharing.virtiofs-needs-updates", @"Fast shared folders need Windows 7 updates");
            } else if([reason isEqual:@"guest-tools-outdated"]||[reason isEqual:@"winfsp-not-installed"]||
                      [reason isEqual:@"service-not-installed"]||[reason isEqual:@"viofs-driver-missing"]) {
                statusTitle=VIMLocalized(@"session.sharing.virtiofs-needs-tools", @"Install or update Guest Tools for fast shared folders");
            } else {
                statusTitle=VIMLocalized(@"session.sharing.virtiofs-unavailable", @"Fast shared folders unavailable");
            }
            statusSymbol=@"exclamationmark.triangle";
        } else if(!self.virtioFsDeviceAttached&&!isSharedNet) {
            statusTitle=VIMLocalized(@"session.sharing.requires-shared-network", @"Shared folders (Z:) require Shared Network");
            statusSymbol=@"exclamationmark.triangle";
        } else if(self.task.running&&!usingVirtioFS&&!isSharedNet) {
            statusTitle=VIMLocalized(@"session.sharing.requires-shared-network", @"Shared folders (Z:) require Shared Network");
            statusSymbol=@"exclamationmark.triangle";
        } else if(self.task.running&&!usingVirtioFS&&!self.networkLinkConnected) {
            statusTitle=VIMLocalized(@"session.sharing.network-disconnected", @"Network is disconnected — Z: unavailable");
            statusSymbol=@"wifi.slash";
        } else if(self.task.running&&!self.windowsAgent.isConnected) {
            statusTitle=VIMLocalized(@"session.sharing.agent-not-connected", @"Install Guest Tools to mount Z: automatically");
            statusSymbol=@"info.circle";
        } else if(self.task.running&&self.windowsAgent.mountedDrive.length) {
            statusTitle=folders.count==1
                ?[NSString stringWithFormat:VIMLocalized(@"session.sharing.mounted-drive-one", @"Mounted as %@ (1 folder)"),self.windowsAgent.mountedDrive]
                :[NSString stringWithFormat:VIMLocalized(@"session.sharing.mounted-drive-many", @"Mounted as %@ (%lu folders)"),self.windowsAgent.mountedDrive,(unsigned long)folders.count];
            statusSymbol=@"externaldrive.connected.to.line.below";
        } else if(self.task.running&&self.windowsSharesLastError.length&&folders.count>0) {
            statusTitle=[NSString stringWithFormat:VIMLocalized(@"session.sharing.mount-failed", @"Mount failed: %@"),self.windowsSharesLastError];
            statusSymbol=@"exclamationmark.triangle";
        } else if(!folders.count) {
            statusTitle=VIMLocalized(@"session.sharing.no-folders", @"No Shared Folders Configured");
        } else {
            statusTitle=VIMLocalized(@"session.sharing.ready", @"Shared Folders Ready");
        }
        NSMenuItem *statusItem=[self addDeviceItem:statusTitle action:nil toMenu:menu];
        statusItem.enabled=NO;
        if(statusSymbol.length)statusItem.image=[NSImage imageWithSystemSymbolName:statusSymbol accessibilityDescription:nil];
        if(folders.count) {
            [menu addItem:NSMenuItem.separatorItem];
            for(NSDictionary *folder in folders) {
                if(![folder isKindOfClass:NSDictionary.class])continue;
                NSString *name=[folder[@"Name"] isKindOfClass:NSString.class]?folder[@"Name"]:@"";
                NSString *folderPath=[folder[@"Path"] isKindOfClass:NSString.class]?folder[@"Path"]:@"";
                if(!name.length||!folderPath.length)continue;
                BOOL readOnly=[folder[@"ReadOnly"] boolValue];
                NSString *itemTitle=readOnly
                    ?[NSString stringWithFormat:VIMLocalized(@"session.sharing.folder-readonly", @"%@ (Read-Only)"),name]
                    :name;
                NSMenuItem *entry=[self addDeviceItem:itemTitle action:@selector(revealSharedFolderFromMenu:) toMenu:menu];
                entry.representedObject=folderPath;
                entry.toolTip=folderPath;
                entry.image=[NSImage imageWithSystemSymbolName:@"folder" accessibilityDescription:nil];
            }
        }
        [menu addItem:NSMenuItem.separatorItem];
        if(self.task.running&&(usingVirtioFS||isSharedNet)&&folders.count>0) {
            NSMenuItem *retry=[self addDeviceItem:VIMLocalized(@"session.sharing.retry-mount", @"Reconnect Shared Folders (Z:)") action:@selector(retryWindowsSharedFolders:) toMenu:menu];
            retry.image=[NSImage imageWithSystemSymbolName:@"arrow.clockwise" accessibilityDescription:nil];
        }
        NSMenuItem *addItem=[self addDeviceItem:VIMLocalized(@"session.sharing.add-folder", @"Add Shared Folder…") action:@selector(addSharedFolderQuickAction:) toMenu:menu];
        addItem.image=[NSImage imageWithSystemSymbolName:@"folder.badge.plus" accessibilityDescription:nil];
        NSMenuItem *hgfs=[self addDeviceItem:@"VMware Tools" action:nil toMenu:menu];
        hgfs.submenu=[self deviceMenuForKind:@"SharedFolders"];
        [self addDeviceItem:VIMLocalized(@"session.sharing.open-settings", @"Open Sharing Settings…") action:@selector(showSharingSettings:) toMenu:menu];
        return;
    }
    if([kind isEqual:@"Keyboard"]) {
        NSArray *shortcuts=self.machine.windowsGuest?
            @[@[@"Ctrl–Alt–Delete",@[@"ctrl",@"alt",@"delete"]],
              @[VIMLocalized(@"session.shortcut.task-manager", @"Ctrl–Shift–Esc (Task Manager)"),@[@"ctrl",@"shift",@"esc"]],
              @[VIMLocalized(@"session.shortcut.windows-key", @"Windows Key"),@[@"meta_l"]],
              @[@"Alt–Tab",@[@"alt",@"tab"]],
              @[@"Alt–F4",@[@"alt",@"f4"]],
              @[VIMLocalized(@"session.shortcut.desktop", @"Win–D (Desktop)"),@[@"meta_l",@"d"]],
              @[VIMLocalized(@"session.shortcut.run", @"Win–R (Run)"),@[@"meta_l",@"r"]],
              @[VIMLocalized(@"session.shortcut.explorer", @"Win–E (Explorer)"),@[@"meta_l",@"e"]],
              @[VIMLocalized(@"session.shortcut.lock-screen", @"Win–L (Lock)"),@[@"meta_l",@"l"]],
              @[VIMLocalized(@"session.shortcut.print-screen", @"Print Screen"),@[@"print"]],
              @[VIMLocalized(@"session.shortcut.insert", @"Insert"),@[@"insert"]],
              @[VIMLocalized(@"session.shortcut.context-menu", @"Context Menu"),@[@"menu"]]]:
            @[@[@"Command–Option–Escape",@[@"meta_l",@"alt",@"esc"]],
            @[@"Command–Tab",@[@"meta_l",@"tab"]],@[@"Command–Space",@[@"meta_l",@"spc"]],
            @[@"Control–Command–Q",@[@"ctrl",@"meta_l",@"q"]],@[VIMLocalized(@"session.control-up-arrow", @"Control–Up Arrow"),@[@"ctrl",@"up"]],
            @[VIMLocalized(@"session.control-down-arrow", @"Control–Down Arrow"),@[@"ctrl",@"down"]],@[VIMLocalized(@"session.control-left-arrow", @"Control–Left Arrow"),@[@"ctrl",@"left"]],
            @[VIMLocalized(@"session.control-right-arrow", @"Control–Right Arrow"),@[@"ctrl",@"right"]],@[@"Shift–Command–3",@[@"shift",@"meta_l",@"3"]],
            @[@"Shift–Command–4",@[@"shift",@"meta_l",@"4"]],@[@"Shift–Command–5",@[@"shift",@"meta_l",@"5"]]];
        for(NSArray *shortcut in shortcuts)[self addDeviceItem:shortcut[0] action:@selector(sendMenuShortcut:) toMenu:menu].representedObject=shortcut[1];
    }
    if([kind isEqual:@"SharedFolders"]) {
        [self populateSharedFoldersMenu:menu];
        return;
    }
}
- (void)populateSharedFoldersMenu:(NSMenu *)menu {
    NSDictionary *cfg=self.machine.editableConfiguration;
    BOOL sfEnabled=VIMWindowsPreferenceEnabled(cfg,@"SharedFoldersEnabled");
    NSMenuItem *toggle=[self addDeviceItem:VIMLocalized(@"session.enable-shared-folders", @"Enable Shared Folders (\\\\vmware-host)") action:@selector(toggleSharedFolders:) toMenu:menu];
    toggle.state=sfEnabled?NSControlStateValueOn:NSControlStateValueOff;
    [menu addItem:NSMenuItem.separatorItem];
    NSArray<NSDictionary<NSString *,id> *> *folders=cfg[@"SharedFolders"]?:@[];
    NSArray *liveFolders=self.vmwareTools.sharedFolders;
    if(folders.count==0) {
        [self addDeviceItem:VIMLocalized(@"session.no-shared-folders", @"No Shared Folders Added") action:nil toMenu:menu].enabled=NO;
    } else {
        for(NSDictionary<NSString *,id> *folder in folders) {
            NSString *name=folder[@"Name"]?:@"";
            NSString *path=folder[@"Path"]?:@"";
            NSControlStateValue permission=[VIMSession readOnlyStateForFolder:folder liveFolders:liveFolders];
            NSString *title=name;
            if(permission==NSControlStateValueOn)
                title=[NSString stringWithFormat:@"%@ (%@)",name,VIMLocalized(@"session.read-only", @"Read-Only")];
            if(permission==NSControlStateValueMixed)
                title=[NSString stringWithFormat:VIMLocalized(@"session.folder-access-mismatch", @"%@ (access differs)"),name];
            NSMenuItem *item=[self addDeviceItem:title action:nil toMenu:menu];
            item.image=[NSImage imageWithSystemSymbolName:@"folder" accessibilityDescription:nil];
            item.toolTip=path;
            NSMenu *sub=[[NSMenu alloc] initWithTitle:name];
            NSMenuItem *reveal=[[NSMenuItem alloc] initWithTitle:VIMLocalized(@"app.show-in-finder", @"Show in Finder") action:@selector(revealSharedFolder:) keyEquivalent:@""];
            reveal.target=self;reveal.representedObject=path;[sub addItem:reveal];
            NSMenuItem *roItem=[[NSMenuItem alloc] initWithTitle:VIMLocalized(@"session.read-only", @"Read-Only") action:@selector(toggleSharedFolderReadOnly:) keyEquivalent:@""];
            roItem.target=self;roItem.representedObject=folder;roItem.state=permission;[sub addItem:roItem];
            [sub addItem:NSMenuItem.separatorItem];
            NSMenuItem *remove=[[NSMenuItem alloc] initWithTitle:VIMLocalized(@"session.remove", @"Remove") action:@selector(removeSharedFolder:) keyEquivalent:@""];
            remove.target=self;remove.representedObject=folder;[sub addItem:remove];
            item.submenu=sub;
        }
    }
    [menu addItem:NSMenuItem.separatorItem];
    [self addDeviceItem:VIMLocalized(@"session.add-shared-folder", @"Add Shared Folder…") action:@selector(addSharedFolder:) toMenu:menu];
    [menu addItem:NSMenuItem.separatorItem];
    BOOL cpEnabled=VIMWindowsPreferenceEnabled(cfg,@"ClipboardSyncEnabled");
    NSMenuItem *cp=[self addDeviceItem:VIMLocalized(@"session.clipboard-sync", @"Clipboard Sync") action:@selector(toggleVMwareClipboardSync:) toMenu:menu];
    cp.state=cpEnabled?NSControlStateValueOn:NSControlStateValueOff;
    BOOL afEnabled=VIMWindowsPreferenceEnabled(cfg,@"AutoFitEnabled");
    NSMenuItem *af=[self addDeviceItem:VIMLocalized(@"session.auto-fit-resolution", @"Auto-Fit Resolution") action:@selector(toggleAutoFitResolution:) toMenu:menu];
    af.state=afEnabled?NSControlStateValueOn:NSControlStateValueOff;
    [menu addItem:NSMenuItem.separatorItem];
    [self addDeviceItem:VIMLocalized(@"session.shared-folders-settings", @"Shared Folders Settings…") action:@selector(showSharingSettings:) toMenu:menu];
}
- (void)refreshSharingToolbarMenu {
    for(NSToolbarItem *top in self.window.toolbar.items) {
        NSArray *items=[top isKindOfClass:NSToolbarItemGroup.class]?[(NSToolbarItemGroup *)top subitems]:@[top];
        for(NSToolbarItem *item in items)
            if([item.itemIdentifier isEqual:@"GuestSharing"]&&[item isKindOfClass:NSMenuToolbarItem.class])
                [self populateDeviceMenu:((NSMenuToolbarItem *)item).menu];
    }
}
// HGFS lists only registered folders and canonicalizes their paths. A share
// with the right name but a different path must never be edited by name.
static NSDictionary *SharingEntry(NSArray *folders, NSDictionary *target) {
    NSData *name=VIMShareNameKey(target[@"Name"]);
    for(NSDictionary *folder in folders)
        if([VIMShareNameKey(folder[@"Name"]) isEqual:name])return folder;
    return nil;
}

+ (NSControlStateValue)readOnlyStateForFolder:(NSDictionary *)folder liveFolders:(NSArray *)folders {
    NSDictionary *live=SharingEntry(folders,folder);
    BOOL readOnly=[folder[@"ReadOnly"] boolValue];
    if(live&&(!VIMSharedFolderMatchesPath(folder,live[@"Path"])||[live[@"ReadOnly"] boolValue]!=readOnly))
        return NSControlStateValueMixed;
    return readOnly?NSControlStateValueOn:NSControlStateValueOff;
}

// AppKit and the diagnostic command run synchronously on the main thread.
// Also exclude same-machine re-entry from observers or nested modal loops.
static NSError *PerformSharingAction(VIMMachine *machine, NSString *key, NSError *(^action)(void)) {
    NSCAssert(NSThread.isMainThread,@"Sharing actions run on the main thread");
    static NSMutableSet<NSString *> *active;
    if(!active)active=[NSMutableSet set];
    NSString *identifier=SessionKey(machine);
    if([active containsObject:identifier])
        return [NSError errorWithDomain:@"VirtualIntelMac.Session" code:2 userInfo:@{
            @"Reason":@"Busy",@"Setting":key,NSLocalizedDescriptionKey:
            VIMLocalized(@"session.sharing-busy", @"Another sharing change is in progress. Try again when it finishes.")}];
    [active addObject:identifier];
    @try {return action();}
    @finally {[active removeObject:identifier];}
}

static void RefreshSharingAfterFailure(VIMMachine *machine, NSString *key) {
    NSError *failure=nil;
    NSDictionary *current=[machine editableConfigurationWithError:&failure];
    // With a busy lock the launch snapshot may be older than the displayed
    // preference. Leave the current menu intact until a fresh read succeeds.
    if(failure&&![failure.userInfo[@"Reason"] isEqual:@"Blocked"])return;
    NSMutableDictionary *values=[NSMutableDictionary dictionary];
    if([key isEqual:@"SharedFolders"]) {
        values[key]=current[key]?:@[];
        values[@"SharedFoldersEnabled"]=@(VIMWindowsPreferenceEnabled(current,@"SharedFoldersEnabled"));
    } else {
        NSString *primary=machine.windowsGuest?VIMWindowsPreferenceKey(key):key;
        values[primary]=machine.windowsGuest?@(VIMWindowsPreferenceEnabled(current,primary)):(current[primary]?:@YES);
    }
    [NSNotificationCenter.defaultCenter postNotificationName:VIMSharingStateInvalidated object:machine
        userInfo:@{@"Identifier":SessionKey(machine),@"Keys":[NSSet setWithArray:values.allKeys],@"Changes":values}];
    if(machine.windowsGuest)[sessions[SessionKey(machine)] refreshSharingToolbarMenu];
}

static NSString *FolderAccess(NSDictionary *folder, NSDictionary *target) {
    if(!folder)return @"Absent";
    if(!VIMSharedFolderMatchesPath(target,folder[@"Path"]))return @"Replaced";
    return [folder[@"ReadOnly"] boolValue]?@"ReadOnly":@"Writable";
}

static NSString *FolderAccessLabel(NSString *access) {
    if([access isEqual:@"ReadOnly"])return VIMLocalized(@"session.folder-read-only", @"read-only");
    if([access isEqual:@"Writable"])return VIMLocalized(@"session.folder-writable", @"writable");
    if([access isEqual:@"Absent"])return VIMLocalized(@"session.folder-absent", @"not shared");
    if([access isEqual:@"Replaced"])return VIMLocalized(@"session.folder-replaced", @"a different folder");
    return VIMLocalized(@"session.folder-unknown", @"unverified");
}

// Retry only the missing part of an operation. Never re-register a matching
// share, clear unrelated handles, or change global sharing for a single row.
static BOOL ApplyFolderTarget(VIMVMwareToolsController *tools, VIMSettingsResult *result, NSError **error) {
    NSDictionary *folder=result.replacementFolder,*target=folder?:result.previousFolder;
    NSDictionary *live=SharingEntry(tools.sharedFolders,target);
    if(live&&!VIMSharedFolderMatchesPath(target,live[@"Path"]))return NO;
    BOOL enable=[result.changes[@"SharedFoldersEnabled"] boolValue];
    BOOL accepted=YES;
    NSError *cause=nil;
    if(!folder) {
        if(!live)return YES;
        accepted=[tools removeSharedFolderNamed:live[@"Name"]];
    } else if(!live) {
        if(result.previousFolder)return NO;
        accepted=[tools addSharedFolderNamed:folder[@"Name"] path:folder[@"Path"] readOnly:[folder[@"ReadOnly"] boolValue]
                               enableSharing:enable error:&cause];
    } else if([live[@"ReadOnly"] boolValue]!=[folder[@"ReadOnly"] boolValue]) {
        if(!result.previousFolder)return NO;
        accepted=[tools setReadOnly:[folder[@"ReadOnly"] boolValue] forSharedFolderNamed:live[@"Name"]];
    } else if(enable&&!tools.sharedFoldersEnabled) {
        tools.sharedFoldersEnabled=YES;
    }
    // Even an operation returning NO may already have changed HGFS. Verify
    // the actual registration, permissions and any coupled enable before retry.
    live=SharingEntry(tools.sharedFolders,target);
    BOOL applied=folder?(live&&VIMSharedFolderMatchesPath(folder,live[@"Path"])&&
        [live[@"ReadOnly"] boolValue]==[folder[@"ReadOnly"] boolValue]&&(!enable||tools.sharedFoldersEnabled)):!live;
    if(!applied&&!accepted&&error)*error=cause?:[NSError errorWithDomain:@"VirtualIntelMac.Session" code:4
        userInfo:@{@"Reason":@"HGFSRejected",@"Setting":@"SharedFolders",NSLocalizedDescriptionKey:
            VIMLocalized(@"session.folder-operation-failed", @"The running VM could not apply the shared folder change.")}];
    return applied;
}

- (NSError *)folderFailureForMachine:(VIMMachine *)machine result:(VIMSettingsResult *)result
                           reverted:(BOOL)reverted cause:(NSError *)cause retryable:(BOOL)retryable {
    NSDictionary *target=result.replacementFolder?:result.previousFolder;
    NSError *readFailure=nil;
    NSDictionary *current=[machine editableConfigurationWithError:&readFailure];
    NSString *saved=FolderAccess(SharingEntry(current[@"SharedFolders"],target),target);
    if(readFailure&&(![readFailure.userInfo[@"Reason"] isEqual:@"Blocked"]||
                     [readFailure.userInfo[@"Setting"] isEqual:@"SharedFolders"]))saved=@"Unknown";
    VIMVMwareToolsController *tools=self.vmwareTools;
    NSString *live=tools?FolderAccess(SharingEntry(tools.sharedFolders,target),target):@"Unknown";
    NSString *summary=[NSString stringWithFormat:
        VIMLocalized(@"session.folder-access-report", @"The saved folder is %@. The running VM lists it as %@."),
        FolderAccessLabel(saved),FolderAccessLabel(live)];
    BOOL enabled=VIMWindowsPreferenceEnabled(current,@"SharedFoldersEnabled");
    if(!readFailure&&tools&&enabled!=tools.sharedFoldersEnabled) {
        NSString *detail=enabled
            ?VIMLocalized(@"session.folder-sharing-enabled-mismatch", @"Sharing is enabled in Settings but disabled in the running VM.")
            :VIMLocalized(@"session.folder-sharing-disabled-mismatch", @"Sharing is disabled in Settings but enabled in the running VM.");
        summary=[NSString stringWithFormat:@"%@ %@",summary,detail];
    }
    NSString *guidance=reverted
        ?VIMLocalized(@"session.folder-reverted", @"The previous setting was restored. Check folder access and try the change again.")
        :retryable?VIMLocalized(@"session.folder-retry", @"Check folder access and choose Try Again to apply the saved change.")
                  :VIMLocalized(@"session.folder-review", @"Review Shared Folders and restart the VM to apply the current settings.");
    NSMutableDictionary *info=[@{@"Setting":@"SharedFolders",@"Reason":reverted?@"LiveReverted":@"LiveMismatch",
        @"SavedState":saved,@"LiveState":live,NSLocalizedDescriptionKey:[NSString stringWithFormat:@"%@ %@",summary,guidance]} mutableCopy];
    if(cause)info[NSUnderlyingErrorKey]=cause;
    if(!readFailure)info[@"SavedSharingEnabled"]=@(enabled);
    if(tools)info[@"LiveSharingEnabled"]=@(tools.sharedFoldersEnabled);
    if(retryable) {
        __weak VIMSession *weakSession=self;
        __weak VIMVMwareToolsController *weakTools=tools;
        info[@"RetryLiveEdit"]=[^NSError *{
            return PerformSharingAction(machine,@"SharedFolders",^NSError *{
                VIMSession *session=weakSession;
                if(!session||sessions[SessionKey(machine)]!=session||!weakTools||session.vmwareTools!=weakTools)
                    return nil; // A restarted controller loads its own configuration.
                NSError *failure=[session reconcileFolderEdit:result machine:machine retry:YES];
                if(failure)RefreshSharingAfterFailure(machine,@"SharedFolders");
                else {
                    [machine notifySettingsResult:result];
                    [session refreshSharingToolbarMenu];
                }
                return failure;
            });
        } copy];
    }
    return [NSError errorWithDomain:@"VirtualIntelMac.Session" code:3 userInfo:info];
}

- (NSError *)reconcileFolderEdit:(VIMSettingsResult *)result machine:(VIMMachine *)machine retry:(BOOL)retry {
    VIMVMwareToolsController *tools=self.vmwareTools;
    if(!tools)return nil;
    NSDictionary *target=result.replacementFolder?:result.previousFolder;
    NSDictionary *before=SharingEntry(tools.sharedFolders,target);
    // An offline configured share was never registered. Editing it only
    // changes the package. A delayed retry, however, must check ownership.
    BOOL enabledBefore=tools.sharedFoldersEnabled;
    NSError *failure=nil;
    BOOL current=[machine sharedFolderEditIsCurrent:result error:&failure];
    if(current&&!retry&&result.previousFolder&&!before)return nil;
    for(unsigned attempt=0;current&&attempt<(retry?1:2);attempt++) {
        BOOL applied=ApplyFolderTarget(tools,result,&failure);
        current=[machine sharedFolderEditIsCurrent:result error:&failure];
        if(applied&&current)return nil;
    }

    BOOL reverted=NO;
    if(current&&!retry) {
        // Only an add can change both registration and global sharing. Undo
        // partial effects only if they were introduced by this very action.
        if(!result.previousFolder&&!before) {
            NSDictionary *live=SharingEntry(tools.sharedFolders,target);
            if(live&&VIMSharedFolderMatchesPath(target,live[@"Path"])&&
               [live[@"ReadOnly"] boolValue]==[target[@"ReadOnly"] boolValue])
                [tools removeSharedFolderNamed:live[@"Name"]];
            if(result.changes[@"SharedFoldersEnabled"]&&tools.sharedFoldersEnabled!=enabledBefore)
                tools.sharedFoldersEnabled=enabledBefore;
        }
        NSDictionary *after=SharingEntry(tools.sharedFolders,target);
        if(((!before&&!after)||[before isEqual:after])&&
           (!result.changes[@"SharedFoldersEnabled"]||tools.sharedFoldersEnabled==enabledBefore))
            reverted=[machine restoreSharedFolderEdit:result error:&failure];
    }
    BOOL retryable=!reverted&&current&&![failure.userInfo[@"Reason"] isEqual:@"Superseded"];
    return [self folderFailureForMachine:machine result:result reverted:reverted cause:failure retryable:retryable];
}

+ (BOOL)saveSharingEdit:(VIMSettingsEdit)edit forMachine:(VIMMachine *)machine error:(NSError **)error {
    NSString *key=VIMSettingKeyForEdit(edit)?:@"SharedFolders";
    NSError *failure=PerformSharingAction(machine,key,^NSError *{
        VIMSettingsResult *result=[machine saveSharingEditWithResult:edit];
        if(result.state==VIMSettingsUnchanged)return nil;
        if(result.state!=VIMSettingsQueued&&result.state!=VIMSettingsPublished) {
            RefreshSharingAfterFailure(machine,key);
            return result.error;
        }
        VIMSession *session=sessions[SessionKey(machine)];
        NSDictionary *changes=result.changes;
        if(!machine.windowsGuest) {
            if(changes[@"ClipboardEnabled"])[session updateClipboardForBoot:session.usernameBoot];
        } else if(session) {
            if(changes[@"SharedFolders"]) {
                NSError *liveError=[session reconcileFolderEdit:result machine:machine retry:NO];
                if(liveError) {
                    RefreshSharingAfterFailure(machine,@"SharedFolders");
                    return liveError;
                }
            } else if(changes[@"SharedFoldersEnabled"]) {
                session.vmwareTools.sharedFoldersEnabled=[changes[@"SharedFoldersEnabled"] boolValue];
            } else if(changes[@"ClipboardSyncEnabled"]) {
                session.vmwareTools.clipboardSyncEnabled=[changes[@"ClipboardSyncEnabled"] boolValue];
            } else if(changes[@"AutoFitEnabled"]) {
                BOOL enabled=[changes[@"AutoFitEnabled"] boolValue];
                session.vmwareTools.autoFitEnabled=enabled;
                if(enabled) {
                    session.lastRequestedSize=NSZeroSize;
                    [session scheduleResize];
                } else {
                    [session.resizeTimer invalidate];
                    session.resizeTimer=nil;
                }
            }
            [session refreshSharingToolbarMenu];
        }
        [machine notifySettingsResult:result];
        return result.error;
    });
    if(error)*error=failure;
    return failure==nil;
}
- (void)commitSharingEdit:(VIMSettingsEdit)edit {
    NSError *error=nil;
    if(![VIMSession saveSharingEdit:edit forMachine:self.machine error:&error])VIMPresentError(error,self.window);
}
- (void)toggleSharedFolders:(id)sender {
    [self commitSharingEdit:VIMSharingPreferenceEdit(@"SharedFoldersEnabled",nil)];
}
- (void)revealSharedFolder:(NSMenuItem *)sender {
    NSString *path=sender.representedObject;
    if([path isKindOfClass:NSString.class]&&path.length)
        [NSWorkspace.sharedWorkspace activateFileViewerSelectingURLs:@[[NSURL fileURLWithPath:path]]];
}
- (void)toggleSharedFolderReadOnly:(NSMenuItem *)sender {
    NSDictionary *folder=sender.representedObject;
    if([folder isKindOfClass:NSDictionary.class])
        [self commitSharingEdit:VIMChangeSharedFolder(folder,@(![folder[@"ReadOnly"] boolValue]))];
}
- (void)removeSharedFolder:(NSMenuItem *)sender {
    NSDictionary *folder=sender.representedObject;
    if([folder isKindOfClass:NSDictionary.class])[self commitSharingEdit:VIMChangeSharedFolder(folder,nil)];
}
- (void)addSharedFolder:(id)sender {
    NSOpenPanel *panel=[NSOpenPanel openPanel];
    panel.canChooseDirectories=YES;panel.canChooseFiles=NO;panel.allowsMultipleSelection=NO;
    panel.prompt=VIMLocalized(@"session.add-folder", @"Add Folder");
    [panel beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(response==NSModalResponseOK&&panel.URL)[self commitSharingEdit:VIMAddSharedFolder(panel.URL)];
    }];
}
- (void)toggleVMwareClipboardSync:(id)sender {
    [self commitSharingEdit:VIMSharingPreferenceEdit(@"ClipboardSyncEnabled",nil)];
}
- (void)toggleAutoFitResolution:(id)sender {
    if(self.machine.windowsGuest)[self commitSharingEdit:VIMSharingPreferenceEdit(@"AutoFitEnabled",nil)];
}
- (void)showOpticalSettings:(id)sender {[VIMMachineSettings showForMachine:self.machine section:@"Hardware" category:@"CD/DVD" window:self.window];}
- (void)copyGuestIPAddress:(NSMenuItem *)sender {
    // The menu may have stayed open through a network change. Never copy a
    // stale address or a non-address represented object from another action.
    if(!self.task.running||!self.networkLinkConnected||![self.guestIPAddresses containsObject:sender.representedObject])return;
    NSPasteboard *pasteboard=NSPasteboard.generalPasteboard;
    [pasteboard clearContents];[pasteboard setString:sender.representedObject forType:NSPasteboardTypeString];
}
- (void)changeNetworkConnection:(NSMenuItem *)sender {
    NSString *mode=sender.tag?@[@"shared",@"host",@"bridged"][sender.tag-1]:VIMNetworkMode(self.machine.editableConfiguration);
    [VIMSession changeNetworkMode:mode connected:sender.tag!=0 machine:self.machine window:self.window completion:^(NSError *error){if(error)VIMPresentError(error,self.window);}];
}
- (void)changeAudioChoice:(NSMenuItem *)sender {
    NSDictionary *choice=sender.representedObject;NSError *error=nil;
    BOOL input=[choice[@"Input"] boolValue];
    if([VIMAudioSelection(self.machine.editableConfiguration,input) isEqual:choice[@"UID"]])return;
    if(![self.machine saveSettings:@{@"AudioEnabled":@YES,(input?@"AudioInputDevice":@"AudioOutputDevice"):choice[@"UID"]} error:&error]){VIMPresentError(error,self.window);return;}
    if(self.task.running) {
        NSAlert *alert=[NSAlert new];alert.messageText=input?VIMLocalized(@"session.restart-to-change-the-microphone", @"Restart to change the microphone"):VIMLocalized(@"session.restart-to-change-sound-output", @"Restart to change sound output");
        alert.informativeText=VIMLocalized(@"session.your-selection-is-saved-it-will-take-effect-the-next", @"Your selection is saved. It will take effect the next time this virtual Mac starts.");
        [alert addButtonWithTitle:VIMLocalized(@"common.ok", @"OK")];VIMPresentAlert(alert,self.window,nil);
    }
}
- (void)menuNeedsUpdate:(NSMenu *)menu {
    NSString *kind=[menu isKindOfClass:VIMLiveDeviceMenu.class]?((VIMLiveDeviceMenu *)menu).deviceKind:menu.identifier;
    if([kind isEqual:VIMUSBMenuTitle]||[kind isEqual:@"USB"])[self populateUSBMenu:menu];
    else if([@[@"CD/DVD",@"Network",@"Sound Output",@"Microphone",@"Keyboard",@"SharedFolders",@"Sharing"] containsObject:kind])[self populateDeviceMenu:menu];
}
- (void)refreshUSBToolbar:(NSNotification *)notification {
    for(NSToolbarItem *top in self.window.toolbar.items) {
        NSArray *items=[top isKindOfClass:NSToolbarItemGroup.class]?[(NSToolbarItemGroup *)top subitems]:@[top];
        for(NSToolbarItem *item in items)if([item.itemIdentifier isEqual:@"GuestUSB"]&&[item isKindOfClass:NSMenuToolbarItem.class])
            [self populateUSBMenu:((NSMenuToolbarItem *)item).menu];
        // Replacing the group while AppKit is dismissing its pull-down can
        // leave the selected segment drawn as pressed. Update its menu in place.
    }
}
/// Lists host devices; a checkmark means the device is connected to the guest.
- (void)populateUSBMenu:(NSMenu *)menu {
    NSString *toolbarTitle=ToolbarMenuTitle(menu);
    [menu removeAllItems];WithToolbarMenuTitle(menu,toolbarTitle);
    NSArray *devices=VIMHostUSBDevices();
    NSMutableSet *listed=[NSMutableSet set];
    for(NSDictionary *device in devices) {
        NSMenuItem *item=[menu addItemWithTitle:device[@"Name"] action:@selector(toggleUSBDevice:) keyEquivalent:@""];
        item.target=self;item.representedObject=device;[listed addObject:device[@"Identifier"]];
        item.state=self.usbAttached[device[@"Identifier"]]?NSControlStateValueOn:NSControlStateValueOff;
        item.enabled=!self.usbOperationPending;
        if([device[@"Vendor"] length])item.toolTip=device[@"Vendor"];
    }
    // A device unplugged from the Mac while connected can still be released.
    for(NSString *identifier in self.usbAttached) if(![listed containsObject:identifier]) {
        NSMenuItem *item=[menu addItemWithTitle:[self.usbAttached[identifier] stringByAppendingString:@" (unplugged)"] action:@selector(toggleUSBDevice:) keyEquivalent:@""];
        item.target=self;item.representedObject=@{@"Identifier":identifier,@"Name":self.usbAttached[identifier]};item.state=NSControlStateValueOn;
    }
    if(!devices.count&&!self.usbAttached.count) {
        NSMenuItem *empty=[menu addItemWithTitle:VIMLocalized(@"session.no-usb-devices-connected-to-this-mac", @"No USB Devices Connected to This Mac") action:nil keyEquivalent:@""];
        empty.enabled=NO;
    }
}
+ (NSArray<NSString *> *)windowsUSBArgumentsForGuest:(NSString *)guest {
    if(VIMIsXPWindowsGuest(guest)) {
        // Windows XP SP2/SP3 and XP x64 SP2 have inbox usbehci.sys + usbuhci.sys
        // (no inbox xHCI driver); attach ICH9 EHCI + 3x UHCI companion controllers
        // exposing bus=usb.0 (6 ports) while keeping tablet & relative mouse on
        // ports 1-2 and leaving ports 3-6 available for USB passthrough (usb-redir).
        return @[
            @"-global",@"apic-common.vapic=off",
            @"-device",@"ich9-usb-ehci1,id=usb,addr=0x1d.7,multifunction=on",
            @"-device",@"ich9-usb-uhci1,masterbus=usb.0,firstport=0,addr=0x1d.0,multifunction=on",
            @"-device",@"ich9-usb-uhci2,masterbus=usb.0,firstport=2,addr=0x1d.1,multifunction=on",
            @"-device",@"ich9-usb-uhci3,masterbus=usb.0,firstport=4,addr=0x1d.2,multifunction=on",
            @"-device",@"usb-tablet,id=tablet,bus=usb.0,port=1",
            @"-device",@"usb-mouse,id=relative-mouse,bus=usb.0,port=2"];
    }
    if([guest isEqual:@"win7"]||[guest isEqual:@"vista"]) {
        // Windows Vista / 7 SP1 have no inbox USB 3.0 (xHCI) driver; attach
        // ICH9 EHCI + UHCI companion controllers (inbox usbehci.sys / usbuhci.sys)
        // on multifunction PCI slot 0x1d so all 6 usb.0 ports accept Low, Full,
        // and High speed devices (keyboard, tablet, relative mouse, USB passthrough).
        return @[
            @"-device",@"ich9-usb-ehci1,id=usb,addr=0x1d.7,multifunction=on",
            @"-device",@"ich9-usb-uhci1,masterbus=usb.0,firstport=0,addr=0x1d.0,multifunction=on",
            @"-device",@"ich9-usb-uhci2,masterbus=usb.0,firstport=2,addr=0x1d.1,multifunction=on",
            @"-device",@"ich9-usb-uhci3,masterbus=usb.0,firstport=4,addr=0x1d.2,multifunction=on",
            @"-device",@"usb-kbd,id=keyboard,bus=usb.0,port=1",
            @"-device",@"usb-tablet,id=tablet,bus=usb.0,port=2",
            @"-device",@"usb-mouse,id=relative-mouse,bus=usb.0,port=3"];
    }
    return @[
        @"-device",@"qemu-xhci,id=xhci",
        @"-device",@"usb-kbd,id=keyboard,bus=xhci.0",
        @"-device",@"usb-tablet,id=tablet,bus=xhci.0",
        @"-device",@"usb-mouse,id=relative-mouse,bus=xhci.0"];
}
+ (BOOL)windowsGuestUsesUSB2Storage:(NSString *)guest {
    return [@[@"tiger",@"leopard",@"snowleopard",@"winxp",@"vista",@"win7"] containsObject:guest?:@""];
}
+ (BOOL)windowsGuestUsesUSB2Only:(NSString *)guest {
    return [@[@"winxp",@"vista",@"win7"] containsObject:guest?:@""];
}
- (void)ensureUSBClient {
    if(!self.usbClient) {
        self.usbClient=[VIMUSBClient new];
        BOOL winUSB3=self.machine.windowsGuest&&VIMWindowsUsesUSB3ForConfiguration(self.machine.guest,self.machine.configuration);
        self.usbClient.useUSB2Storage=[@[@"tiger",@"leopard",@"snowleopard"] containsObject:self.machine.guest]||(self.machine.windowsGuest&&!winUSB3);
        self.usbClient.useUSB2Only=self.machine.windowsGuest&&!winUSB3;
        self.usbClient.useXHCIOnly=winUSB3;
    }
}
- (void)abortBootUSBDevices:(NSArray<NSDictionary *> *)bootList fromIndex:(NSUInteger)index completion:(void (^)(void))completion {
    if(!self.task.running||index>=bootList.count){if(completion)completion();return;}
    __weak VIMSession *weakSelf=self;
    [self.usbClient abortBootDevice:bootList[index] control:self.control completion:^{
        VIMSession *cur=weakSelf;
        if(!cur||!cur.task.running){if(completion)completion();return;}
        [cur abortBootUSBDevices:bootList fromIndex:index+1 completion:completion];
    }];
}
- (void)waitForPreservedUSBDevice:(NSDictionary *)preserved
                         deadline:(NSTimeInterval)deadline
                       completion:(void (^)(NSDictionary *matched,BOOL replaced))completion {
    if(!self.task.running||self.shutdownRequested||self.forceResetRequested){completion(nil,NO);return;}
    BOOL locationOccupiedByDifferentDevice=NO;
    for(NSDictionary *candidate in VIMHostUSBDevices()) {
        if(VIMHostUSBDeviceMatchesPreserved(candidate,preserved)) {
            completion(candidate,NO);
            return;
        }
        if([candidate[@"LocationID"] isEqual:preserved[@"LocationID"]]) {
            locationOccupiedByDifferentDevice=YES;
        }
    }
    if(locationOccupiedByDifferentDevice){completion(nil,YES);return;}
    if(NSProcessInfo.processInfo.systemUptime>=deadline){completion(nil,NO);return;}
    __weak VIMSession *weakSelf=self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,150*NSEC_PER_MSEC),dispatch_get_main_queue(),^{
        VIMSession *cur=weakSelf;
        if(!cur||!cur.task.running||cur.shutdownRequested||cur.forceResetRequested){completion(nil,NO);return;}
        [cur waitForPreservedUSBDevice:preserved deadline:deadline completion:completion];
    });
}
- (void)requestPreservedUSBStorageAccessWithDeadline:(NSTimeInterval)deadline
                                          launchTask:(NSTask *)launchTask
                                             attempt:(NSUInteger)attempt
                                              device:(NSDictionary *)device
                                           protected:(NSArray<NSURL *> *)protectedURLs
                                               probe:(void (^)(void (^reply)(BOOL verifiedStorageAccess,NSError *error)))probe
                                          completion:(void (^)(BOOL verifiedStorageAccess,NSError *error))completion {
    if(!self.task||self.task!=launchTask||!self.task.running||self.shutdownRequested||self.forceResetRequested) {
        completion(NO,VIMSessionError(VIMLocalized(@"usbclient.this-virtual-mac-has-stopped", @"This virtual machine has stopped.")));
        return;
    }
    __weak VIMSession *weakSelf=self;
    probe(^(BOOL verifiedStorageAccess,NSError *error){
        VIMSession *cur=weakSelf;
        if(!cur||cur.task!=launchTask||!cur.task.running||cur.shutdownRequested||cur.forceResetRequested) {
            completion(NO,VIMSessionError(VIMLocalized(@"usbclient.this-virtual-mac-has-stopped", @"This virtual machine has stopped.")));
            return;
        }
        if(!error&&verifiedStorageAccess){completion(YES,nil);return;}
        BOOL privacyDenied=(error&&[error.domain isEqual:@"VirtualIntelMac.USB"]&&
            ((uint32_t)error.code==(uint32_t)kIOReturnNotPermitted||(uint32_t)error.code==(uint32_t)kIOReturnNotPrivileged));
        if(privacyDenied){completion(NO,error);return;}
        NSError *infoError=nil;
        NSDictionary *info=VIMHostUSBStorageInfo(device,protectedURLs,&infoError);
        if(info&&[info[@"Protected"] boolValue]){completion(NO,error?:infoError);return;}
        NSTimeInterval now=NSProcessInfo.processInfo.systemUptime;
        if(now>=deadline){completion(NO,error);return;}
        int64_t delayMs=(int64_t)MIN((NSUInteger)350,(NSUInteger)(150+attempt*100));
        NSTimeInterval remainingMs=(deadline-now)*1000.0;
        if(remainingMs<(double)delayMs)delayMs=MAX((int64_t)50,(int64_t)remainingMs);
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW,delayMs*NSEC_PER_MSEC),dispatch_get_main_queue(),^{
            VIMSession *retry=weakSelf;
            if(!retry||retry.task!=launchTask||!retry.task.running||retry.shutdownRequested||retry.forceResetRequested) {
                completion(NO,VIMSessionError(VIMLocalized(@"usbclient.this-virtual-mac-has-stopped", @"This virtual machine has stopped.")));
                return;
            }
            [retry requestPreservedUSBStorageAccessWithDeadline:deadline launchTask:launchTask attempt:attempt+1 device:device protected:protectedURLs probe:probe completion:completion];
        });
    });
}
- (void)attachBootUSBDevices:(NSArray<NSDictionary *> *)bootList
                       index:(NSUInteger)index
                   protected:(NSArray *)protected
                  completion:(void (^)(void))completion {
    NSTask *launchTask=self.task;
    if(!launchTask||!launchTask.running||self.shutdownRequested||self.forceResetRequested||index>=bootList.count){if(completion)completion();return;}
    NSDictionary *prepared=bootList[index];
    NSDictionary *preserved=prepared[@"Device"];
    NSString *identifier=prepared[@"Identifier"];
    __weak VIMSession *weakSelf=self;
    void (^advance)(void)=^{
        VIMSession *cur=weakSelf;
        if(!cur||cur.task!=launchTask||!cur.task.running||cur.shutdownRequested||cur.forceResetRequested){if(completion)completion();return;}
        [cur attachBootUSBDevices:bootList index:index+1 protected:protected completion:completion];
    };
    NSTimeInterval deadline=NSProcessInfo.processInfo.systemUptime+2.5;
    [self waitForPreservedUSBDevice:preserved deadline:deadline completion:^(NSDictionary *matched,BOOL replaced){
        VIMSession *cur=weakSelf;
        if(!cur||cur.task!=launchTask||!cur.task.running||cur.shutdownRequested||cur.forceResetRequested){if(completion)completion();return;}
        if(!matched) {
            [cur.log writeData:[[NSString stringWithFormat:@"[ChimeraVM] Skipping preserved USB device \"%@\" on restart (%@).\n",
                preserved[@"Name"]?:identifier,replaced?@"different device detected on same port":@"device did not reappear"] dataUsingEncoding:NSUTF8StringEncoding]];
            [cur.usbClient abortBootDevice:prepared control:cur.control completion:advance];
            return;
        }
        NSDictionary *mergedMatched=VIMMergePreservedUSBDeviceMetadata(matched,preserved);
        NSMutableDictionary *checked=[mergedMatched mutableCopy];
        if(![VIMUSBTrimmedStringProperty(mergedMatched[@"SerialNumber"]) length])checked[@"RequireExactRegistryEntry"]=@YES;
        BOOL knownStorage=[preserved[@"StorageInterface"] boolValue]||[mergedMatched[@"StorageInterface"] boolValue];
        VIMRunPreservedUSBStoragePreflight(
            knownStorage,
            ^BOOL{
                VIMSession *alive=weakSelf;
                return alive&&alive.task==launchTask&&alive.task.running&&!alive.shutdownRequested&&!alive.forceResetRequested;
            },
            ^NSDictionary *(NSError **err){
                return VIMHostUSBStorageInfo(checked,protected,err);
            },
            ^(void (^reply)(BOOL verifiedStorageAccess,NSError *error)){
                VIMSession *session=weakSelf;
                if(!session){reply(NO,VIMSessionError(VIMLocalized(@"usbclient.this-virtual-mac-has-stopped", @"This virtual machine has stopped.")));return;}
                NSTimeInterval accessDeadline=NSProcessInfo.processInfo.systemUptime+2.5;
                [session requestPreservedUSBStorageAccessWithDeadline:accessDeadline launchTask:launchTask attempt:0 device:checked protected:protected probe:^(void (^probeReply)(BOOL,NSError *)){
                    VIMHostRequestUSBStorageAccessWithResult(checked,protected,probeReply);
                } completion:reply];
            },
            ^(void (^reply)(NSError *error)){
                VIMHostReleaseUSBDisks(checked,protected,NO,reply);
            },
            ^NSError *{
                return VIMSessionError(VIMLocalized(@"usbclient.this-virtual-mac-has-stopped", @"This virtual machine has stopped."));
            },
            ^NSError *{
                return VIMSessionError(VIMLocalized(@"hostusb.this-device-contains-virtual-intel-mac-or-its-library-and-2", @"This device contains ChimeraVM or its library and cannot be unmounted. Move the app and library to another drive first."));
            },
            ^NSError *{
                return VIMSessionError(VIMLocalized(@"session.usb-storage-access-could-not-be-verified", @"USB storage access could not be verified before unmounting."));
            },
            ^(void (^releaseRemountedStorage)(void (^done)(NSError *error))){
                VIMSession *cap=weakSelf;
                if(!cap||cap.task!=launchTask||!cap.task.running||cap.shutdownRequested||cap.forceResetRequested){advance();return;}
                [cap.usbClient completeBootDevice:prepared device:checked processID:cap.task.processIdentifier control:cap.control releaseMountedStorage:releaseRemountedStorage shouldAbort:^BOOL{
                    VIMSession *live=weakSelf;
                    return !live||live.task!=launchTask||!live.task.running||live.shutdownRequested||live.forceResetRequested;
                } completion:^(NSError *captureError){
                    VIMSession *doneSession=weakSelf;
                    if(!doneSession||doneSession.task!=launchTask||!doneSession.task.running){advance();return;}
                    BOOL qmpUncertain=(captureError&&[captureError.domain isEqual:@"VirtualIntelMac.Control"]&&captureError.code==3);
                    if(qmpUncertain) {
                        // Helper captured the device and the client kept its
                        // session intact. Record it for post-reconnect
                        // reconciliation and recover QMP before touching remaining
                        // boot devices.
                        if(!doneSession.usbAttached)doneSession.usbAttached=[NSMutableDictionary dictionary];
                        if(!doneSession.usbAttachedDevices)doneSession.usbAttachedDevices=[NSMutableDictionary dictionary];
                        doneSession.usbAttached[identifier]=mergedMatched[@"Name"];
                        doneSession.usbAttachedDevices[identifier]=mergedMatched;
                        [doneSession.log writeData:[[NSString stringWithFormat:@"[ChimeraVM] QMP transport was interrupted while confirming boot USB device \"%@\" (%@); reconnecting before continuing.\n",
                            mergedMatched[@"Name"]?:identifier,captureError.localizedDescription?:@"unknown error"] dataUsingEncoding:NSUTF8StringEncoding]];
                        if(doneSession.control.isReady) {
                            advance();
                        } else {
                            [doneSession.control reconnectWithCompletion:^(NSError *reconnError){
                                VIMSession *afterReconn=weakSelf;
                                if(!afterReconn||afterReconn.task!=launchTask||!afterReconn.task.running){if(completion)completion();return;}
                                if(reconnError) {
                                    // Still guaranteed in RUN_STATE_PRELAUNCH (cont
                                    // has not been sent); abort cleanly instead of
                                    // launching with unattached boot placeholders.
                                    [afterReconn abortFailedPausedStartupWithError:reconnError];
                                    return;
                                }
                                advance();
                            }];
                        }
                        return;
                    }
                    if(captureError) {
                        [doneSession.log writeData:[[NSString stringWithFormat:@"[ChimeraVM] Preserved USB device \"%@\" could not be attached before boot (%@).\n",
                            mergedMatched[@"Name"]?:identifier,captureError.localizedDescription?:@"unknown error"] dataUsingEncoding:NSUTF8StringEncoding]];
                    } else {
                        if(!doneSession.usbAttached)doneSession.usbAttached=[NSMutableDictionary dictionary];
                        if(!doneSession.usbAttachedDevices)doneSession.usbAttachedDevices=[NSMutableDictionary dictionary];
                        doneSession.usbAttached[identifier]=mergedMatched[@"Name"];
                        doneSession.usbAttachedDevices[identifier]=mergedMatched;
                        [doneSession.log writeData:[[NSString stringWithFormat:@"[ChimeraVM] Preserved USB device \"%@\" attached to guest controller before firmware boot.\n",
                            mergedMatched[@"Name"]?:identifier] dataUsingEncoding:NSUTF8StringEncoding]];
                    }
                    advance();
                }];
            },
            ^(NSString *reason){
                VIMSession *aborted=weakSelf;
                if(!aborted||aborted.task!=launchTask||!aborted.task.running){advance();return;}
                [aborted.log writeData:[[NSString stringWithFormat:@"[ChimeraVM] Skipping preserved USB device \"%@\" (%@).\n",
                    mergedMatched[@"Name"]?:identifier,reason?:@"authorization unavailable"] dataUsingEncoding:NSUTF8StringEncoding]];
                [aborted.usbClient abortBootDevice:prepared control:aborted.control completion:advance];
            });
    }];
}
- (void)reconcileAttachedBootUSBDevicesWithResultCompletion:(void (^)(BOOL transportUncertain))completion {
    if(!self.task.running||!self.usbClient||!self.usbAttached.count) {
        if(completion)completion(NO);
        return;
    }
    NSArray<NSString *> *identifiers=[self.usbAttached.allKeys copy];
    __weak VIMSession *weakSelf=self;
    [self.usbClient reconcileBootDevices:identifiers control:self.control resultCompletion:^(NSSet<NSString *> *dropped,BOOL transportUncertain){
        VIMSession *cur=weakSelf;
        if(cur&&dropped.count) {
            for(NSString *identifier in dropped) {
                NSString *name=cur.usbAttached[identifier]?:identifier;
                [cur.usbAttached removeObjectForKey:identifier];
                [cur.usbAttachedDevices removeObjectForKey:identifier];
                [cur.log writeData:[[NSString stringWithFormat:@"[ChimeraVM] Removed disconnected boot USB device \"%@\".\n",name] dataUsingEncoding:NSUTF8StringEncoding]];
            }
            [cur refreshUSBToolbar:nil];
        }
        if(completion)completion(transportUncertain);
    }];
}
- (void)applyInitialNetworkLinkDownWithRemainingAttempts:(NSUInteger)remainingAttempts completion:(void (^)(NSError *))completion {
    if(!self.task.running){if(completion)completion(VIMSessionError(VIMLocalized(@"usbclient.this-virtual-mac-has-stopped", @"This virtual machine has stopped.")));return;}
    __weak VIMSession *weakSelf=self;
    [self.control execute:@"set_link" arguments:@{@"name":@"ethernet",@"up":@NO} completion:^(id result,NSError *error){
        (void)result;
        VIMSession *cur=weakSelf;
        if(!cur||!cur.task.running){if(completion)completion(error?:VIMSessionError(VIMLocalized(@"usbclient.this-virtual-mac-has-stopped", @"This virtual machine has stopped.")));return;}
        if(!error){if(completion)completion(nil);return;}
        if(remainingAttempts==0||cur.shutdownRequested||cur.forceResetRequested){if(completion)completion(error);return;}
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW,(int64_t)(400*NSEC_PER_MSEC)),dispatch_get_main_queue(),^{
            VIMSession *retry=weakSelf;
            if(!retry||!retry.task.running){if(completion)completion(error);return;}
            if(retry.control.isReady) {
                [retry applyInitialNetworkLinkDownWithRemainingAttempts:remainingAttempts-1 completion:completion];
                return;
            }
            [retry.control reconnectWithCompletion:^(NSError *reconnError){
                if(reconnError){if(completion)completion(reconnError);return;}
                [weakSelf applyInitialNetworkLinkDownWithRemainingAttempts:remainingAttempts-1 completion:completion];
            }];
        });
    }];
}
- (void)abortFailedPausedStartupWithError:(NSError *)error {
    BOOL hadShutdownRequested=self.shutdownRequested;
    BOOL preserveRequestedReset=VIMShouldPreserveResetOnPrelaunchAbort(self.forceResetRequested,self.shutdownRequested);
    self.startupCoordinationPending=NO;
    self.usbOperationPending=NO;
    for(NSDictionary *prepared in self.pendingBootUSBAttachments) {
        [prepared[@"Listener"] closeAndReturnError:NULL];
        NSString *path=prepared[@"Path"];
        if(path.length)unlink(path.fileSystemRepresentation);
    }
    if(!preserveRequestedReset) {
        self.pendingBootUSBAttachments=nil;
        self.usbAttached=nil;
        self.usbAttachedDevices=nil;
        self.forceResetRequested=NO;
        self.relaunchToFirmware=NO;
        self.relaunchForGraphics=NO;
        self.relaunchForGuestReboot=NO;
        self.shutdownRequested=YES;
    }
    [self.usbClient stop];self.usbClient=nil;
    [self updatePauseToolbarItem];
    [self.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] %@; terminating prelaunch instance.\n",
        (error&&!preserveRequestedReset&&!hadShutdownRequested)?
            [NSString stringWithFormat:@"Startup failed while paused in prelaunch (%@)",error.localizedDescription?:@"unknown error"]:
            (preserveRequestedReset?@"Startup cancelled for requested reset while paused in prelaunch":@"Startup cancelled while paused in prelaunch")] dataUsingEncoding:NSUTF8StringEncoding]];
    if(self.task.running)VIMForceTerminateTask(self.task);
    if(error&&!preserveRequestedReset&&!hadShutdownRequested)VIMPresentError(error,self.window);
}
- (void)handleUncertainStartupRecoveryFailure:(NSError *)error {
    self.startupCoordinationPending=NO;
    self.shutdownButton.enabled=YES;
    [self updatePauseToolbarItem];
    [self refreshRunState];
    [self.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] Control channel could not confirm guest state after resume (%@); leaving VM running to avoid data loss.\n",
        error.localizedDescription?:@"unknown error"] dataUsingEncoding:NSUTF8StringEncoding]];
    if(error)VIMPresentError(error,self.window);
}
- (void)reconcilePostResumeBootUSBWithRemainingAttempts:(NSUInteger)remainingAttempts {
    [self reconcilePostResumeBootUSBWithRemainingAttempts:remainingAttempts forceRecovery:NO];
}
- (void)reconcilePostResumeBootUSBWithRemainingAttempts:(NSUInteger)remainingAttempts forceRecovery:(BOOL)forceRecovery {
    NSTask *launchTask=self.task;
    BOOL needsReconcile=(self.usbClient&&self.usbAttached.count>0);
    BOOL needsControlRecovery=(self.control&&!self.control.isReady);
    if(!launchTask||!launchTask.running||(!forceRecovery&&!needsReconcile&&!needsControlRecovery))return;
    __weak VIMSession *weakSelf=self;
    void (^runReconcile)(void)=^{
        VIMSession *live=weakSelf;
        if(!live||live.task!=launchTask||!live.task.running)return;
        [live reconcileAttachedBootUSBDevicesWithResultCompletion:^(BOOL transportUncertain){
            VIMSession *after=weakSelf;
            if(!after||after.task!=launchTask||!after.task.running)return;
            if(!transportUncertain) {
                [after refreshRunState];
                return;
            }
            if(remainingAttempts==0) {
                [after.log writeData:[@"[ChimeraVM] Post-resume boot USB reconciliation failed after QMP reconnect retries.\n" dataUsingEncoding:NSUTF8StringEncoding]];
                [after refreshRunState];
                VIMPresentError(VIMSessionError(VIMLocalized(@"session.the-control-connection-was-interrupted-while-verifying-boot-usb-devices", @"The control connection was interrupted while verifying boot USB devices.")),after.window);
                return;
            }
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW,(int64_t)(500*NSEC_PER_MSEC)),dispatch_get_main_queue(),^{
                VIMSession *retry=weakSelf;
                if(!retry||retry.task!=launchTask||!retry.task.running)return;
                [retry reconcilePostResumeBootUSBWithRemainingAttempts:remainingAttempts-1 forceRecovery:YES];
            });
        }];
    };
    if(self.control.isReady) {
        runReconcile();
        return;
    }
    [self.control reconnectWithCompletion:^(NSError *reconnError){
        VIMSession *afterReconn=weakSelf;
        if(!afterReconn||afterReconn.task!=launchTask||!afterReconn.task.running)return;
        if(reconnError) {
            if(remainingAttempts==0) {
                [afterReconn.log writeData:[[NSString stringWithFormat:@"[ChimeraVM] Control channel reconnect failed after guest resume (%@).\n",
                    reconnError.localizedDescription?:@"unknown error"] dataUsingEncoding:NSUTF8StringEncoding]];
                [afterReconn refreshRunState];
                VIMPresentError(reconnError,afterReconn.window);
                return;
            }
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW,(int64_t)(500*NSEC_PER_MSEC)),dispatch_get_main_queue(),^{
                VIMSession *retry=weakSelf;
                if(!retry||retry.task!=launchTask||!retry.task.running)return;
                [retry reconcilePostResumeBootUSBWithRemainingAttempts:remainingAttempts-1 forceRecovery:YES];
            });
            return;
        }
        runReconcile();
    }];
}
- (void)completePausedStartupWithNetworkDisconnected:(BOOL)networkDisconnected windowsGuest:(BOOL)windowsGuest remainingAttempts:(NSUInteger)remainingAttempts {
    [self completePausedStartupWithNetworkDisconnected:networkDisconnected windowsGuest:windowsGuest remainingAttempts:remainingAttempts confirmedPaused:YES];
}
- (void)completePausedStartupWithNetworkDisconnected:(BOOL)networkDisconnected windowsGuest:(BOOL)windowsGuest remainingAttempts:(NSUInteger)remainingAttempts confirmedPaused:(BOOL)confirmedPaused {
    NSTask *launchTask=self.task;
    if(!launchTask||!launchTask.running){self.startupCoordinationPending=NO;[self updatePauseToolbarItem];return;}
    __weak VIMSession *weakSelf=self;
    VIMCoordinatePausedStartup(
        networkDisconnected,
        remainingAttempts,
        confirmedPaused,
        ^BOOL{
            VIMSession *cur=weakSelf;
            if(!cur||cur.task!=launchTask||!cur.task.running) {
                if(cur){cur.startupCoordinationPending=NO;[cur updatePauseToolbarItem];}
                return NO;
            }
            return YES;
        },
        ^BOOL{
            VIMSession *cur=weakSelf;
            return !cur||cur.shutdownRequested||cur.forceResetRequested;
        },
        ^BOOL{
            VIMSession *cur=weakSelf;
            return cur.control.isReady;
        },
        ^(void (^done)(NSError *error)){
            VIMSession *cur=weakSelf;
            if(!cur){done(VIMSessionError(VIMLocalized(@"usbclient.this-virtual-mac-has-stopped", @"This virtual machine has stopped.")));return;}
            [cur.control reconnectWithCompletion:done];
        },
        ^(void (^done)(BOOL transportUncertain)){
            VIMSession *cur=weakSelf;
            if(!cur){done(YES);return;}
            [cur reconcileAttachedBootUSBDevicesWithResultCompletion:done];
        },
        ^(NSString *command,void (^done)(id result,NSError *error)){
            VIMSession *cur=weakSelf;
            if(!cur){done(nil,VIMSessionError(VIMLocalized(@"usbclient.this-virtual-mac-has-stopped", @"This virtual machine has stopped.")));return;}
            [cur.control execute:command arguments:@{} completion:done];
        },
        ^(void (^done)(NSError *error)){
            VIMSession *cur=weakSelf;
            if(!cur){done(VIMSessionError(VIMLocalized(@"usbclient.this-virtual-mac-has-stopped", @"This virtual machine has stopped.")));return;}
            [cur applyInitialNetworkLinkDownWithRemainingAttempts:1 completion:done];
        },
        ^(void (^work)(void)){
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW,(int64_t)(400*NSEC_PER_MSEC)),dispatch_get_main_queue(),work);
        },
        ^NSError *{
            return VIMSessionError(VIMLocalized(@"session.the-control-connection-did-not-confirm-guest-startup", @"The control connection did not confirm guest startup."));
        },
        ^NSError *{
            return VIMSessionError(VIMLocalized(@"session.the-control-connection-was-interrupted-while-verifying-boot-usb-devices", @"The control connection was interrupted while verifying boot USB devices."));
        },
        ^NSError *(NSString *runState){
            return VIMSessionError([NSString stringWithFormat:VIMLocalized(@"session.the-virtual-machine-entered-an-unexpected-state-during-startup", @"The virtual machine entered an unexpected state (%@) during startup."),runState?:@"unknown"]);
        },
        ^{
            VIMSession *live=weakSelf;
            if(!live||live.task!=launchTask||!live.task.running)return;
            live.startupCoordinationPending=NO;
            live.shutdownButton.enabled=YES;
            [live updatePauseToolbarItem];
            [live refreshRunState];
            if(windowsGuest&&live.bootToFirmwareOnStart)[live startBootMenuKeyInjection];
            [live reconcilePostResumeBootUSBWithRemainingAttempts:3];
        },
        ^(NSError *error){
            [weakSelf abortFailedPausedStartupWithError:error];
        },
        ^(NSError *error){
            [weakSelf handleUncertainStartupRecoveryFailure:error];
        });
}
- (void)toggleUSBDevice:(NSMenuItem *)sender {
    if(self.usbOperationPending||!self.task.running)return;
    NSDictionary *device=sender.representedObject;NSString *identifier=device[@"Identifier"];
    if(!self.usbAttached)self.usbAttached=[NSMutableDictionary dictionary];
    __weak VIMSession *weakSelf=self;
    if(self.usbAttached[identifier]) {
        self.usbOperationPending=YES;
        [self.usbClient disconnectDevice:identifier control:self.control completion:^(NSError *error){
            weakSelf.usbOperationPending=NO;
            if(error)VIMPresentError(error,weakSelf.window);
            else {[weakSelf.usbAttached removeObjectForKey:identifier];[weakSelf.usbAttachedDevices removeObjectForKey:identifier];[weakSelf refreshUSBToolbar:nil];}
        }];
        return;
    }
    self.usbOperationPending=YES;
    [self ensureUSBClient];
    [self.usbClient verifyGuestRunningWithControl:self.control completion:^(NSError *runError){
        VIMSession *session=weakSelf;
        if(!session)return;
        session.usbOperationPending=NO;
        if(runError){VIMPresentError(runError,session.window);return;}
        if(!session.task.running)return;
        NSMutableArray *protected=[NSMutableArray arrayWithObject:NSBundle.mainBundle.bundleURL];
        [protected addObjectsFromArray:VIMLibraryLocation.configuredURLs];
        for(VIMSession *other in sessions.allValues)if(other.machine.URL)[protected addObject:other.machine.URL];
        NSError *failure=nil;NSDictionary *storage=VIMHostUSBStorageInfo(device,protected,&failure);
        if(!storage||[storage[@"Protected"] boolValue]){VIMPresentError(failure?:VIMSessionError(VIMLocalized(@"session.this-device-contains-virtual-intel-mac-a-virtual-mac-or", @"This device contains ChimeraVM, a virtual machine, or its library and cannot be unmounted. Move those files to another drive first.")),session.window);return;}
        void (^connect)(void)=^{
            VIMSession *active=weakSelf;if(!active.task.running)return;
            active.usbOperationPending=YES;
            [active ensureUSBClient];
            [active.usbClient prepareWithCompletion:^(NSError *error){
                if(error||!weakSelf.task.running){weakSelf.usbOperationPending=NO;if(error)VIMPresentError(error,weakSelf.window);return;}
                [weakSelf.usbClient connectDevice:device processID:weakSelf.task.processIdentifier directory:weakSelf.runtimeDirectory control:weakSelf.control completion:^(NSError *captureError){
                    weakSelf.usbOperationPending=NO;
                    if(captureError)VIMPresentError(captureError,weakSelf.window);
                    else {
                        weakSelf.usbAttached[identifier]=device[@"Name"];
                        if(!weakSelf.usbAttachedDevices)weakSelf.usbAttachedDevices=[NSMutableDictionary dictionary];
                        weakSelf.usbAttachedDevices[identifier]=device;
                    }
                }];
            }];
        };
        void (^requestAccess)(void (^)(void))=^(void (^next)(void)){
            weakSelf.usbOperationPending=YES;
            VIMHostRequestUSBStorageAccess(device,protected,^(NSError *error){
                VIMSession *active=weakSelf;
                if(!active)return;
                active.usbOperationPending=NO;
                if(error){VIMPresentError(error,active.window);return;}
                if(active.task.running)next();
            });
        };
        if(![storage[@"MountedVolumes"] count]){requestAccess(connect);return;}
        NSAlert *alert=[NSAlert new];alert.messageText=[NSString stringWithFormat:VIMLocalized(@"session.connect-to-this-virtual-mac", @"Connect “%@” to this virtual machine?"),device[@"Name"]];
        alert.informativeText=VIMLocalized(@"session.its-disks-must-first-be-unmounted-from-this-mac-save", @"Its disks must first be unmounted from this Mac. Save your work on this device before continuing. They’ll be available to the virtual machine instead.");
        [alert addButtonWithTitle:VIMLocalized(@"session.unmount-and-connect", @"Unmount and Connect")];[alert addButtonWithTitle:VIMLocalized(@"common.cancel", @"Cancel")];[alert addButtonWithTitle:VIMLocalized(@"session.force-unmount", @"Force Unmount…")];
        VIMPresentAlert(alert,session.window,^(NSModalResponse response){
            if(response==NSAlertSecondButtonReturn)return;
            void (^unmount)(BOOL)=^(BOOL force){
                if(!weakSelf.task.running)return;
                weakSelf.usbOperationPending=YES;
                [weakSelf ensureUSBClient];
                [weakSelf.usbClient verifyGuestRunningWithControl:weakSelf.control completion:^(NSError *stillRunningError){
                    VIMSession *active=weakSelf;
                    if(!active)return;
                    active.usbOperationPending=NO;
                    if(stillRunningError){VIMPresentError(stillRunningError,active.window);return;}
                    if(!active.task.running)return;
                    requestAccess(^{
                        VIMSession *ready=weakSelf;
                        if(!ready||!ready.task.running)return;
                        ready.usbOperationPending=YES;
                        [ready ensureUSBClient];
                        [ready.usbClient verifyGuestRunningWithControl:ready.control completion:^(NSError *postAuthError){
                            VIMSession *live=weakSelf;
                            if(!live)return;
                            if(postAuthError){live.usbOperationPending=NO;VIMPresentError(postAuthError,live.window);return;}
                            if(!live.task.running){live.usbOperationPending=NO;return;}
                            [live releaseUSBDisks:device protected:protected force:force completion:^{connect();}];
                        }];
                    });
                }];
            };
            if(response==NSAlertFirstButtonReturn){unmount(NO);return;}
            NSAlert *confirm=[NSAlert new];confirm.messageText=[NSString stringWithFormat:VIMLocalized(@"session.force-unmount-2", @"Force unmount “%@”?"),device[@"Name"]];
            confirm.informativeText=VIMLocalized(@"session.unsaved-changes-on-this-device-may-be-lost-close-apps", @"Unsaved changes on this device may be lost. Close apps using it first if possible.");
            [confirm addButtonWithTitle:VIMLocalized(@"session.force-unmount-and-connect", @"Force Unmount and Connect")];[confirm addButtonWithTitle:VIMLocalized(@"common.cancel", @"Cancel")];
            VIMPresentAlert(confirm,weakSelf.window,^(NSModalResponse answer){if(answer==NSAlertFirstButtonReturn)unmount(YES);});
        });
    }];
}
- (void)releaseUSBDisks:(NSDictionary *)device protected:(NSArray *)protected force:(BOOL)force completion:(void (^)(void))completion {
    __weak VIMSession *weakSelf=self;
    VIMHostReleaseUSBDisks(device,protected,force,^(NSError *error){
        VIMSession *session=weakSelf;session.usbOperationPending=NO;
        if(!error){completion();return;}
        if(force){VIMPresentError(error,session.window);return;}
        NSAlert *alert=[NSAlert new];alert.messageText=[NSString stringWithFormat:VIMLocalized(@"session.couldn-t-be-unmounted", @"“%@” couldn’t be unmounted"),device[@"Name"]];
        alert.informativeText=VIMLocalized(@"session.close-apps-using-this-device-and-try-again-or-force", @"Close apps using this device and try again, or force unmount it to connect it to the virtual machine. Forcing an unmount can lose unsaved changes on the device.");
        [alert addButtonWithTitle:VIMLocalized(@"common.cancel", @"Cancel")];[alert addButtonWithTitle:VIMLocalized(@"session.force-unmount-and-connect", @"Force Unmount and Connect")];
        VIMPresentAlert(alert,session.window,^(NSModalResponse answer){
            if(answer==NSAlertSecondButtonReturn&&weakSelf.task.running) {
                weakSelf.usbOperationPending=YES;
                [weakSelf ensureUSBClient];
                [weakSelf.usbClient verifyGuestRunningWithControl:weakSelf.control completion:^(NSError *recheckError){
                    if(!weakSelf)return;
                    if(recheckError){weakSelf.usbOperationPending=NO;VIMPresentError(recheckError,weakSelf.window);return;}
                    if(!weakSelf.task.running){weakSelf.usbOperationPending=NO;return;}
                    [weakSelf releaseUSBDisks:device protected:protected force:YES completion:completion];
                }];
            }
        });
    });
}
- (void)releaseGuestKeys {[self.displayView releasePressedKeys];}
- (void)sendShortcut:(NSArray<NSString *> *)keys {
    if(self.isPaused||self.pauseTransitionPending)return;
    [self releaseGuestKeys];NSMutableArray *codes=[NSMutableArray array];for(NSString *key in keys)[codes addObject:@{@"type":@"qcode",@"data":key}];
    [self.control execute:@"send-key" arguments:@{@"keys":codes,@"hold-time":@50} completion:^(id result,NSError *error){if(error)VIMPresentError(error,self.window);}];
}
- (void)undo:(id)sender {[self sendShortcut:@[self.machine.windowsGuest?@"ctrl":@"meta_l",@"z"]];}
- (void)cut:(id)sender {[self sendShortcut:@[self.machine.windowsGuest?@"ctrl":@"meta_l",@"x"]];}
- (void)copy:(id)sender {[self sendShortcut:@[self.machine.windowsGuest?@"ctrl":@"meta_l",@"c"]];}
- (void)paste:(id)sender {[self sendShortcut:@[self.machine.windowsGuest?@"ctrl":@"meta_l",@"v"]];}
- (void)selectAll:(id)sender {[self sendShortcut:@[self.machine.windowsGuest?@"ctrl":@"meta_l",@"a"]];}
- (void)sendForceQuitKey:(id)sender {[self sendShortcut:self.machine.windowsGuest?@[@"ctrl",@"shift",@"esc"]:@[@"meta_l",@"alt",@"esc"]];}
- (void)sendMenuShortcut:(NSMenuItem *)sender {[self sendShortcut:sender.representedObject];}
- (void)resetMachine:(id)sender {
    if(!self.task.running||self.forceResetRequested)return;
    void (^reset)(void)=^{
        if(!self.task.running||self.forceResetRequested)return;
        self.forceResetRequested=YES;self.relaunchToFirmware=NO;self.shutdownRequested=NO;self.closeAfterShutdown=NO;
        self.relaunchForGraphics=NO;[self.displayView releasePressedKeys];
        self.displayView.displaySleeping=YES;
        VIMForceTerminateTask(self.task);
    };
    if(VIMSkipsDevelopmentPowerConfirmation()){reset();return;}
    NSAlert *alert=[NSAlert new];alert.messageText=VIMLocalized(@"session.reset-this-mac", @"Reset this Mac?");alert.informativeText=VIMLocalized(@"session.this-forcibly-restarts-the-virtual-mac-unsaved-work-will-be", @"This forcibly restarts the virtual Mac. Unsaved work will be lost, and an installation in progress may be interrupted.");
    [alert addButtonWithTitle:VIMLocalized(@"common.cancel", @"Cancel")];[alert addButtonWithTitle:VIMLocalized(@"ui.reset", @"Reset")];
    VIMPresentAlert(alert,self.window,^(NSModalResponse response){
        if(response==NSAlertSecondButtonReturn)reset();
    });
}
- (void)bootToUEFIFirmware:(id)sender {
    if(!self.supportsFirmwareBootMenu)return;
    if(!self.task.running) {
        NSError *error=nil;
        if(![VIMSession openMachine:self.machine bootToFirmware:YES error:&error])VIMPresentError(error,self.window);
        return;
    }
    if(self.forceResetRequested)return;
    void (^restartToFirmware)(void)=^{
        if(!self.task.running||self.forceResetRequested)return;
        self.relaunchToFirmware=YES;self.forceResetRequested=YES;self.shutdownRequested=NO;self.closeAfterShutdown=NO;
        self.relaunchForGraphics=NO;[self.displayView releasePressedKeys];
        self.displayView.displaySleeping=YES;
        VIMForceTerminateTask(self.task);
    };
    if(VIMSkipsDevelopmentPowerConfirmation()){restartToFirmware();return;}
    NSAlert *alert=[NSAlert new];
    if(self.supportsSeaBIOSBootMenu) {
        alert.messageText=VIMLocalized(@"session.restart-to-bios-boot-menu-title", @"Restart to BIOS Boot Menu?");
        alert.informativeText=VIMLocalized(@"session.restart-to-bios-boot-menu-message", @"This forcibly restarts the virtual machine into the BIOS boot menu. Unsaved work will be lost.");
    } else {
        alert.messageText=VIMLocalized(@"session.restart-to-uefi-firmware-title", @"Restart to UEFI Firmware?");
        alert.informativeText=VIMLocalized(@"session.restart-to-uefi-firmware-message", @"This forcibly restarts the virtual machine into UEFI firmware setup. Unsaved work will be lost.");
    }
    [alert addButtonWithTitle:VIMLocalized(@"common.cancel", @"Cancel")];
    [alert addButtonWithTitle:VIMLocalized(@"ui.restart", @"Restart")];
    VIMPresentAlert(alert,self.window,^(NSModalResponse response){
        if(response==NSAlertSecondButtonReturn)restartToFirmware();
    });
}
- (IBAction)restartToBIOSBootMenu:(nullable id)sender {
    [self bootToUEFIFirmware:sender];
}
- (void)startBootMenuKeyInjection {
    __weak VIMSession *weakSelf=self;
    if(self.bootToFirmwareOnStart) {
        self.firmwareBootStep=0;
        [self.firmwareBootTimer invalidate];
        BOOL seaBIOS=self.supportsSeaBIOSBootMenu;
        self.firmwareBootTimer=[NSTimer scheduledTimerWithTimeInterval:(seaBIOS?0.20:0.25) repeats:YES block:^(NSTimer *timer){
            VIMSession *s=weakSelf;
            if(!s||!s.task.running||s.shutdownRequested){[timer invalidate];s.firmwareBootTimer=nil;return;}
            if(s.isPaused||s.pauseTransitionPending)return;
            NSUInteger step=s.firmwareBootStep++;
            NSString *key=nil;
            if(seaBIOS) {
                if(step<15)key=@"f2";
                else {[timer invalidate];s.firmwareBootTimer=nil;return;}
            } else {
                if(step<14)key=@"f2";
                else if(step==14)key=@"up";
                else if(step==15)key=@"ret";
                else {[timer invalidate];s.firmwareBootTimer=nil;return;}
            }
            [s.control execute:@"send-key" arguments:@{@"keys":@[@{@"type":@"qcode",@"data":key}],@"hold-time":@50} completion:^(id res,NSError *err){}];
        }];
    }
}
- (void)stopBootMenuKeyInjection {
    [self.firmwareBootTimer invalidate];
    self.firmwareBootTimer=nil;
    self.bootToFirmwareOnStart=NO;
}
- (void)changeRetinaMode:(NSMenuItem *)sender {
    if(sender.tag<0||sender.tag>2||self.displayModePending)return;
    if(self.diagnosticPending){VIMPresentError(VIMSessionError(VIMLocalized(@"session.wait-for-the-current-guest-operation-to-finish-then-change", @"Wait for the current guest operation to finish, then change the resolution again.")),self.window);return;}
    [self applyDisplayMode:@[@"space",@"retina",@"scaled"][sender.tag] completion:^(NSDictionary *observed,NSError *error){
        if(error)VIMPresentError(error,self.window);
    }];
}
- (BOOL)supportsRetinaDisplay {return !self.machine.windowsGuest&&VIMGuestSupportsRetinaDisplay(self.machine.editableConfiguration);}
- (BOOL)isWindowsGuest {return self.machine.windowsGuest;}
- (BOOL)windowsSupportsDisplayScaling {return self.machine.windowsGuest&&VIMWindowsGuestSupportsDisplayScaling(self.machine.guest);}
- (BOOL)windowsRetinaEnabled {
    if(!self.machine.windowsGuest)return self.retinaEnabled;
    if(VIMIsXPWindowsGuest(self.machine.guest))return NO;
    NSDictionary *c=self.machine.editableConfiguration;
    NSNumber *v=c[@"RetinaEnabled"];
    if(v)return v.boolValue;
    NSString *mode=c[@"DisplayMode"];
    if([mode isKindOfClass:NSString.class])return ![mode isEqual:@"scaled"];
    return VIMWindowsGuestSupportsLiveHiDPI(self.machine.guest);
}
- (BOOL)windowsAutoDisplayScalingEnabled {
    if(!self.windowsSupportsDisplayScaling)return NO;
    NSDictionary *c=self.machine.editableConfiguration;
    NSNumber *v=c[@"AutoDisplayScalingEnabled"];
    return v?v.boolValue:VIMWindowsGuestSupportsLiveHiDPI(self.machine.guest);
}
- (CGFloat)windowsEffectiveBackingScale {
    CGFloat backing=VIMEffectiveBackingScale(self.window);
    if(self.machine.configuration[@"GuestBuild"])
        return VIMWindowsEffectiveRetinaScaleForConfiguration(self.machine.guest,self.machine.editableConfiguration,self.windowsRetinaEnabled,backing);
    return self.windowsRetinaEnabled?backing:1.0;
}
- (NSSize)windowsRequestedPixelSizeForFactor:(CGFloat)factor {
    BOOL isXP=VIMIsXPWindowsGuest(self.machine.guest);
    return VIMRequestedWindowsGuestPixelSizeWithin(self.displayView.bounds.size, factor,
        isXP?3840.0:5120.0, isXP?2160.0:2880.0);
}
- (void)syncWindowsDisplayScalingExplicit:(BOOL)explicitAction forPixelSize:(NSSize)pixels factor:(CGFloat)factor {
    if(!self.machine.windowsGuest||!self.task.running||!self.vmwareTools)return;
    BOOL autoScale=self.windowsAutoDisplayScalingEnabled;
    BOOL liveCapable=VIMWindowsGuestSupportsLiveHiDPI(self.machine.guest);
    self.vmwareTools.autoDisplayScalingEnabled=autoScale;
    self.vmwareTools.guestSupportsLiveDisplayScaling=liveCapable;
    if(!autoScale) {
        if(explicitAction&&self.lastRequestedScalePercent!=0) {
            self.lastRequestedScalePercent=0;
            [self.vmwareTools resetGuestDisplayScaling];
        }
        return;
    }
    if(!liveCapable&&!explicitAction)return;
    uint32_t pct=self.windowsRetinaEnabled?VIMQuantizedDisplayScalePercent(factor):100u;
    if(explicitAction||pct!=self.lastRequestedScalePercent) {
        self.lastRequestedScalePercent=pct;
        [self.vmwareTools requestGuestDisplayScalingPercent:pct forScreenSize:pixels liveReset:YES];
    }
}
- (void)toggleWindowsRetinaMode:(id)sender {
    if(!self.machine.windowsGuest||VIMIsXPWindowsGuest(self.machine.guest))return;
    BOOL next=!self.windowsRetinaEnabled;
    NSError *error=nil;
    if(![self.machine saveSettings:@{@"RetinaEnabled":@(next),@"DisplayMode":next?@"space":@"scaled"} error:&error]) {
        VIMPresentError(error,self.window);return;
    }
    [VIMSession windowsDisplayPreferencesChangedForMachine:self.machine];
}
- (void)toggleWindowsAutoDisplayScaling:(id)sender {
    if(!self.windowsSupportsDisplayScaling)return;
    BOOL next=!self.windowsAutoDisplayScalingEnabled;
    NSError *error=nil;
    if(![self.machine saveSettings:@{@"AutoDisplayScalingEnabled":@(next)} error:&error]) {
        VIMPresentError(error,self.window);return;
    }
    [VIMSession windowsDisplayPreferencesChangedForMachine:self.machine];
}
- (void)toggleWindowsAutoFit:(id)sender {
    [self toggleAutoFitResolution:sender];
}
- (NSString *)machineIdentifier {return SessionKey(self.machine);}
- (BOOL)windowsGuest {return self.machine.windowsGuest;}
- (BOOL)dynamicResolutionEnabled {
    NSDictionary *config=self.machine.editableConfiguration;
    NSNumber *fit=config[@"AutoFitEnabled"]?:config[@"DynamicResolutionEnabled"];
    return fit?fit.boolValue:YES;
}
- (NSString *)displayRefreshRate {
    return VIMDisplayRefreshRatePreference(self.machine.editableConfiguration);
}
- (NSUInteger)activeRefreshRateHz {
    uint32_t mhz=VIMConfiguredRefreshRateMHz(self.machine.editableConfiguration,self.window.screen?:NSScreen.mainScreen);
    return (mhz+500)/1000;
}
- (NSUInteger)detectedHostRefreshRateHz {
    uint32_t detectedMHz=60000u;
    VIMScreenRefreshPeriodNs(self.window.screen?:NSScreen.mainScreen,&detectedMHz);
    return (detectedMHz+500)/1000;
}
- (void)observeWindowsDisplayReset {
    __weak VIMSession *weakSelf=self;
    __weak VIMVMwareToolsController *weakTools=self.vmwareTools;
    self.vmwareTools.onDisplayReset=^{
        VIMSession *session=weakSelf;
        if(session.vmwareTools==weakTools&&session.task.running&&!session.shutdownRequested)
            [session scheduleResize];
    };
}
- (void)requestWindowsResolution:(NSSize)pixels {
    if(!self.dynamicResolutionEnabled)return;
    BOOL changed=!NSEqualSizes(pixels,self.lastRequestedSize);
    if([self.launchedWindowsGPU isEqual:@"virtio-gpu"]) {
        // Keep a single authoritative resize channel per event to avoid dual-driver races.
        if(self.launchedVirtIOTCLOResize&&self.vmwareTools.guestResolutionCapable) {
            if(changed)self.lastRequestedSize=pixels;
            if(changed||!NSEqualSizes(pixels,self.vmwareTools.guestScreenSize))
                [self.vmwareTools requestGuestResolution:pixels];
        } else if(changed) {
            self.lastRequestedSize=pixels;
            [self.displayConnection requestWidth:pixels.width height:pixels.height density:0];
        }
        return;
    }
    if(changed&&self.windowsAgent.isConnected&&!self.vmwareTools.guestResolutionCapable)
        [self.windowsAgent sendSetDisplayModeWidth:(NSInteger)pixels.width height:(NSInteger)pixels.height bpp:32];
    if(changed) {
        self.lastRequestedSize=pixels;
        [self.displayConnection requestWidth:pixels.width height:pixels.height density:0];
    }
    // A bridge submission does not confirm a guest mode. Let the controller
    // deduplicate pending work or retry a rejected request on the next resize.
    if(changed||!NSEqualSizes(pixels,self.vmwareTools.guestScreenSize))
        [self.vmwareTools requestGuestResolution:pixels];
}
- (void)syncWindowsRefreshRate {
    if(!self.machine.windowsGuest||!self.task.running)return;
    BOOL autoRate=[self.displayRefreshRate isEqual:@"auto"];
    self.displayView.autoRefreshRate=autoRate;
    self.displayView.adaptiveRefresh=self.displayAdaptiveRefresh;
    uint32_t mhz=VIMConfiguredRefreshRateMHz(self.machine.editableConfiguration,self.window.screen?:NSScreen.mainScreen);
    self.displayView.targetRefreshRateHz=(mhz+500)/1000;
    uint32_t effectiveHz=[self.displayView currentHostRefreshHz];
    [self.vmwareTools setHostRefreshHz:effectiveHz];
    if(mhz!=self.lastRequestedRefreshMHz) {
        self.lastRequestedRefreshMHz=mhz;
        [self.displayConnection requestRefreshRateMHz:mhz];
    }
    [self.displayView updateWindowVisibility];
    [self updateInputCoalescerInterval];
}
- (NSInteger)displayFSRSharpness {return VIMDisplayFSRSharpness(self.machine.editableConfiguration);}
- (BOOL)displayAdaptiveRefresh {return VIMDisplayAdaptiveRefresh(self.machine.editableConfiguration);}
- (NSString *)displayScalingFilter {return VIMDisplayScalingFilterPreference(self.machine.editableConfiguration);}
- (NSString *)effectiveDisplayScalingFilter {return VIMEffectiveDisplayScalingFilter(self.machine.editableConfiguration,[VIMMetalView supportsMetalFXScaling]);}
- (NSString *)automaticDisplayScalingFilter {return VIMAutomaticDisplayScalingFilter(self.machine.editableConfiguration,[VIMMetalView supportsMetalFXScaling]);}
+ (void)displayScalingPreferencesChangedForMachine:(VIMMachine *)machine {
    VIMSession *session=sessions[SessionKey(machine)];
    session.displayView.scalingFilter=VIMScalingFilterFromString(session.effectiveDisplayScalingFilter);
    session.displayView.metalFXSharpness=(float)VIMDisplayMetalFXSharpness(machine.editableConfiguration)/100.0f;
    session.displayView.fsrSharpness=(float)VIMDisplayFSRSharpness(machine.editableConfiguration)/100.0f;
}
+ (void)previewMetalFXSharpness:(NSInteger)percent forMachine:(VIMMachine *)machine {
    VIMSession *session=sessions[SessionKey(machine)];
    if(!session)return;
    session.displayView.metalFXSharpness=(float)MAX(0,MIN(100,percent))/100.0f;
}
+ (void)previewFSRSharpness:(NSInteger)percent forMachine:(VIMMachine *)machine {
    VIMSession *session=sessions[SessionKey(machine)];
    if(!session)return;
    session.displayView.fsrSharpness=(float)MAX(0,MIN(100,percent))/100.0f;
}
+ (void)displayRefreshPreferencesChangedForMachine:(VIMMachine *)machine {
    VIMSession *session=sessions[SessionKey(machine)];
    session.displayView.adaptiveRefresh=session.displayAdaptiveRefresh;
    [session syncWindowsRefreshRate];
}
+ (void)windowsDisplayPreferencesChangedForMachine:(VIMMachine *)machine {
    VIMSession *session=sessions[SessionKey(machine)];
    if(session&&session.machine.windowsGuest) {
        session.displayMode=session.windowsRetinaEnabled?@"space":@"scaled";
        session.retinaEnabled=session.windowsRetinaEnabled;
        if(session.task.running) {
            CGFloat factor=session.windowsEffectiveBackingScale;
            NSSize pixels=[session windowsRequestedPixelSizeForFactor:factor];
            [session requestWindowsResolution:pixels];
            [session syncWindowsDisplayScalingExplicit:YES forPixelSize:pixels factor:factor];
        }
    }
}
+ (nullable VIMVMwareToolsController *)runningVMwareToolsForMachine:(VIMMachine *)machine {
    return sessions[SessionKey(machine)].vmwareTools;
}
+ (void)dynamicResolutionPreferencesChangedForMachine:(VIMMachine *)machine {
    VIMSession *session=sessions[SessionKey(machine)];
    if(session.dynamicResolutionEnabled){session.lastRequestedSize=NSZeroSize;[session scheduleResize];}
}
+ (void)inputPreferencesChangedForMachine:(VIMMachine *)machine {
    VIMSession *session=sessions[SessionKey(machine)];
    if(!session)return;
    [session.displayView releaseInputCapture];
    if(session.machine.windowsGuest) {
        session.tabletTrim=0;
        session.displayView.windowsKeyboardMapping=VIMWindowsKeyboardMappingFromConfig(machine.editableConfiguration);
    } else {
        session.tabletTrim=VIMConfiguredTabletTrim(machine.editableConfiguration,session.automaticTabletTrim);
    }
    session.displayView.releaseWithControlOption=![machine.editableConfiguration[@"InputReleaseShortcut"] isEqual:@"command-option"];
    session.displayView.relativeMouseRawInput=machine.relativeMouseRawInputEnabled;
    if(session.machine.windowsGuest&&session.task.running&&session.windowsAgent.isConnected) {
        [session.windowsAgent sendSetMouseAccel:!machine.relativeMouseRawInputEnabled];
    }
}
- (void)changeDisplayScalingFilter:(NSMenuItem *)sender {
    NSString *filter=sender.representedObject;
    if(![@[@"auto",@"linear",@"nearest",@"metalfx",@"fsr1"] containsObject:filter])return;
    NSError *error=nil;
    if(![self.machine saveSettings:@{@"DisplayScalingFilter":filter} error:&error]){VIMPresentError(error,self.window);return;}
    [VIMSession displayScalingPreferencesChangedForMachine:self.machine];
}
- (void)changeDisplayRefreshRate:(NSMenuItem *)sender {
    NSString *rate=sender.representedObject;
    if(![@[@"auto",@"60",@"75",@"90",@"120",@"144"] containsObject:rate])return;
    NSError *error=nil;
    if(![self.machine saveSettings:@{@"DisplayRefreshRate":rate} error:&error]){VIMPresentError(error,self.window);return;}
    [VIMSession displayRefreshPreferencesChangedForMachine:self.machine];
}
- (void)toggleDynamicResolution:(id)sender {
    if(self.machine.windowsGuest){[self toggleWindowsAutoFit:sender];return;}
    BOOL next=!self.dynamicResolutionEnabled;
    NSError *error=nil;
    if(![self.machine saveSettings:@{@"DynamicResolutionEnabled":@(next)} error:&error]){VIMPresentError(error,self.window);return;}
    if(next){self.lastRequestedSize=NSZeroSize;[self scheduleResize];}
}
- (void)resetToRecommendedWindowSize:(id)sender {
    if(!self.window||(self.window.styleMask&NSWindowStyleMaskFullScreen))return;
    NSScreen *screen=self.window.screen?:NSScreen.mainScreen;
    CGFloat chrome=NSHeight(self.window.frame)-NSHeight(self.window.contentView.frame);
    NSSize chosen=self.machine.windowsGuest?
        VIMDefaultWindowsContentSize(screen.visibleFrame.size,chrome):
        VIMDefaultGuestContentSize(screen.visibleFrame.size,chrome);
    [self.window setContentSize:chosen];
    [self.window center];
    [self.window setFrame:[self.window constrainFrameRect:self.window.frame toScreen:screen] display:YES];
    self.preservingPersistedAutoFitTarget=NO;
    self.lastRequestedSize=NSZeroSize;
    [self scheduleResize];
}
- (void)applyDisplayMode:(NSString *)mode completion:(void (^)(NSDictionary *,NSError *))completion {
    if(![@[@"space",@"retina",@"scaled"] containsObject:mode]){completion(nil,VIMSessionError(VIMLocalized(@"session.choose-more-space-retina-or-scaled", @"Choose More Space, Retina or Scaled.")));return;}
    if([mode isEqual:@"retina"]&&!self.supportsRetinaDisplay){completion(nil,VIMSessionError(VIMLocalized(@"session.this-version-of-mac-os-x-supports-more-space-and", @"This version of Mac OS X supports More Space and Scaled, but not Retina resolution.")));return;}
    NSError *error=nil;
    BOOL nextRetina=![mode isEqual:@"scaled"];
    NSMutableDictionary *settings=[@{@"DisplayMode":mode,@"RetinaEnabled":@(nextRetina)} mutableCopy];
    if(self.machine.windowsGuest&&nextRetina) {
        settings[@"AutoDisplayScalingEnabled"]=@YES;
    }
    if(!self.task.running||self.machine.windowsGuest) {
        if(![self.machine saveSettings:settings error:&error]){completion(nil,error);return;}
        self.displayMode=mode;self.retinaEnabled=nextRetina;
        self.displayView.scalingFilter=VIMScalingFilterFromString(self.effectiveDisplayScalingFilter);
        if(self.task.running&&self.machine.windowsGuest){
            self.preservingPersistedAutoFitTarget=YES;
            self.lastRequestedSize=NSZeroSize;
            [self scheduleResize];
            [self syncWindowsGuestDPIIfNeeded];
        }
        completion(nil,nil);return;
    }
    if(!self.resizeArmed||self.preparing||self.guestPending||self.preparationRequested||self.clipboardPending||self.bootPolicyPending||self.displayModePending) {
        completion(nil,VIMSessionError(VIMLocalized(@"session.wait-until-macos-has-reached-the-desktop-and-setup-has", @"Wait until macOS has reached the desktop and setup has finished, then change the resolution again.")));return;
    }
    CGFloat factor=[mode isEqual:@"scaled"]?1:([mode isEqual:@"retina"]?2:self.window.backingScaleFactor);
    NSSize requested=VIMRequestedGuestPixelSizeWithin(self.displayView.bounds.size,factor,self.machine.preMetalGuest,
        [mode isEqual:@"retina"],self.openGLLargeResizeReady,self.machine.guestDisplayMaxWidth);
    NSUInteger width=requested.width,height=requested.height;
    [self.resizeTimer invalidate];self.displayModePending=YES;self.guestPending=YES;
    void (^finished)(NSDictionary *,NSError *)=^(NSDictionary *observed,NSError *failure){
        self.displayModePending=NO;self.guestPending=NO;
        if(!failure) {
            NSError *saveError=nil;
            [self.machine saveSettings:settings error:&saveError];
            self.displayMode=mode;self.retinaEnabled=![mode isEqual:@"scaled"];
            self.lastRequestedSize=NSMakeSize(width,height);
            self.observedDisplayMode=observed;
            if(self.hostAssemblyDisplayBootstrap)
                [self.log writeData:[@"\n[ChimeraVM] Host-assembled Big Sur selected its desktop display mode.\n" dataUsingEncoding:NSUTF8StringEncoding]];
            self.hostAssemblyDisplayBootstrap=NO;
            if(saveError)failure=saveError;
        } else {self.lastRequestedSize=NSZeroSize;[self scheduleResize];}
        completion(observed,failure);
        [self refreshGuestStatus];
    };
    void (^selectMode)(void)=^{
        // Keep the existing panel/frame transport; choose the 1×/2× mode
        // actually advertised by macOS, rather than recreating the GPU.
        [self.displayConnection requestWidth:width height:height
            density:self.machine.preMetalGuest?([mode isEqual:@"retina"]?2:1):0];
        [self.guestAgent runExecutable:@"/usr/bin/stat" arguments:@[@"-f",@"%u",@"/dev/console"] timeout:10 completion:^(NSDictionary *result,NSError *failure){
            NSString *uid=[[NSString alloc] initWithData:result[@"stdout"]?:NSData.data encoding:NSUTF8StringEncoding];
            uid=[uid stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
            if(failure||![result[@"exitcode"] isEqual:@0]||uid.integerValue<501||[uid rangeOfCharacterFromSet:NSCharacterSet.decimalDigitCharacterSet.invertedSet].location!=NSNotFound) {
                finished(nil,failure?:VIMSessionError(VIMLocalized(@"session.sign-in-to-this-mac-before-changing-its-display-resolution", @"Sign in to this Mac before changing its display resolution.")));return;
            }
            NSString *tool=self.machine.preMetalGuest?@"/Library/Application Support/Virtual Intel Mac/GuestTools/guest-display":[self.displayToolDirectory stringByAppendingPathComponent:@"guest-display"];
            NSArray *arguments=@[@(width).stringValue,@(height).stringValue,[mode isEqual:@"retina"]?@"2":@"1"];
            [self.guestAgent runConsoleExecutable:tool arguments:arguments timeout:15 completion:^(NSDictionary *reply,NSError *issue){
                NSString *detail=[[NSString alloc] initWithData:reply[@"stderr"]?:NSData.data encoding:NSUTF8StringEncoding];
                id observed=[NSJSONSerialization JSONObjectWithData:reply[@"stdout"]?:NSData.data options:0 error:nil];
                BOOL verified=[observed isKindOfClass:NSDictionary.class]&&[observed[@"PixelWidth"] isEqual:@(width)]&&
                    [observed[@"PixelHeight"] isEqual:@(height)]&&[observed[@"Scale"] isEqual:([mode isEqual:@"retina"]?@2:@1)];
                NSString *explanation=self.displayPolicyRestartRequired&&[mode isEqual:@"retina"]?
                    VIMLocalized(@"session.restart-this-virtual-mac-once-to-finish-enabling-retina-display", @"Restart this virtual machine once to finish enabling Retina display modes."):
                    [VIMLocalized(@"session.macos-couldn-t-apply-and-verify-that-display-resolution", @"macOS couldn’t apply and verify that display resolution. ") stringByAppendingString:detail.length?detail:VIMLocalized(@"session.try-again-after-the-desktop-appears", @"Try again after the desktop appears.")];
                NSError *error=issue?:([reply[@"exitcode"] isEqual:@0]&&verified?nil:VIMSessionError(explanation));
                finished(verified?observed:nil,error);
            }];
        }];
    };
    if(self.machine.preMetalGuest||self.displayToolDirectory){selectMode();return;}
    NSURL *tools=[NSBundle.mainBundle.resourceURL URLByAppendingPathComponent:self.machine.preMetalGuest?[@"Runtime/OpenGLGuests/" stringByAppendingString:self.machine.guest]:@"Runtime/GuestTools"];
    [self.guestAgent stageFiles:@{@"guest-display":[tools URLByAppendingPathComponent:@"guest-display"]}
        progress:nil completion:^(NSDictionary *receipt,NSError *failure){
        if(failure){finished(nil,failure);return;}
        NSString *directory=receipt[@"Directory"];
        [self.guestAgent runExecutable:@"/bin/chmod" arguments:@[@"0755",[directory stringByAppendingPathComponent:@"guest-display"]] timeout:10 completion:^(NSDictionary *result,NSError *issue){
            if(issue||![result[@"exitcode"] isEqual:@0]){finished(nil,issue?:VIMSessionError(VIMLocalized(@"session.the-display-helper-couldn-t-be-prepared", @"The display helper couldn’t be prepared.")));return;}
            // The verified helper executes as the console user. Permit exact
            // path traversal, not directory listing or modification. This
            // staging directory contains only the two non-secret binaries.
            [self.guestAgent runExecutable:@"/bin/chmod" arguments:@[@"0711",directory] timeout:10 completion:^(NSDictionary *secured,NSError *problem){
                if(problem||![secured[@"exitcode"] isEqual:@0]){finished(nil,problem?:VIMSessionError(VIMLocalized(@"session.the-display-helper-couldn-t-be-made-available-to-the", @"The display helper couldn’t be made available to the desktop.")));return;}
                self.displayToolDirectory=directory;
                [self.guestAgent runExecutable:[directory stringByAppendingPathComponent:@"guest-display"]
                    arguments:@[@"--prepare-policy"] timeout:0 completion:^(NSDictionary *policy,NSError *policyError){
                    id observed=[NSJSONSerialization JSONObjectWithData:policy[@"stdout"]?:NSData.data options:0 error:nil];
                    if(policyError||![policy[@"exitcode"] isEqual:@0]||![observed isKindOfClass:NSDictionary.class]) {
                        finished(nil,policyError?:VIMSessionError(VIMLocalized(@"session.the-native-retina-display-policy-couldn-t-be-prepared-try", @"The native Retina display policy couldn’t be prepared. Try again after restarting this Mac.")));return;
                    }
                    self.displayPolicyRestartRequired=[observed[@"RestartRequired"] isEqual:@YES];
                    selectMode();
                }];
            }];
        }];
    }];
}
- (void)showNetworkSettings:(id)sender {[VIMMachineSettings showForMachine:self.machine section:@"Hardware" category:@"Network" window:self.window];}
+ (void)clipboardPreferencesChangedForMachine:(VIMMachine *)machine {
    VIMSession *session=sessions[SessionKey(machine)];
    if(!session)return;
    if(session.machine.windowsGuest) {
        NSDictionary *settings=session.machine.editableConfiguration;
        session.clipboardSharingEnabled=VIMWindowsPreferenceEnabled(settings,@"ClipboardSyncEnabled");
        return;
    }
    [session updateClipboardForBoot:session.usernameBoot];
}
+ (void)sharedFoldersChangedForMachine:(VIMMachine *)machine {
    VIMSession *session=sessions[SessionKey(machine)];
    if(!session||!session.machine.windowsGuest)return;
    session.windowsSharesRetryCount=0;
    [session.windowsSharesRetryTimer invalidate];session.windowsSharesRetryTimer=nil;
    session.windowsSharesLastError=nil;
    [session syncWindowsSharedFoldersWithCompletion:nil];
}
- (void)machineSettingsChanged:(NSNotification *)note {
    NSString *identifier=note.userInfo[@"Identifier"];
    if(!self.machine||![identifier isEqual:SessionKey(self.machine)])return;
    NSSet *keys=[note.userInfo[@"Keys"] isKindOfClass:NSSet.class]?note.userInfo[@"Keys"]:nil;
    if(!keys.count)return;
    NSDictionary *editable=self.machine.editableConfiguration;
    if([keys containsObject:@"WindowsKeyboardMapping"]&&self.machine.windowsGuest) {
        self.displayView.windowsKeyboardMapping=VIMWindowsKeyboardMappingFromConfig(editable);
    }
    if([keys containsObject:@"InputReleaseShortcut"]||[keys containsObject:@"MouseRegionAccommodation"]||
       [keys containsObject:@"RelativeMouseRawInput"]) {
        self.displayView.releaseWithControlOption=![editable[@"InputReleaseShortcut"] isEqual:@"command-option"];
        self.displayView.relativeMouseRawInput=self.machine.relativeMouseRawInputEnabled;
        if(self.machine.windowsGuest) {
            self.tabletTrim=0;
            if([keys containsObject:@"RelativeMouseRawInput"]&&self.task.running&&self.windowsAgent.isConnected) {
                [self.windowsAgent sendSetMouseAccel:!self.machine.relativeMouseRawInputEnabled];
            }
        } else self.tabletTrim=VIMConfiguredTabletTrim(editable,self.automaticTabletTrim);
    }
    if([keys containsObject:@"DisplayScalingFilter"]||[keys containsObject:@"DisplayMetalFXSharpness"]||
       [keys containsObject:@"DisplayFSRSharpness"]||
       [keys containsObject:@"DisplayMode"]||[keys containsObject:@"RetinaEnabled"]) {
        self.displayView.scalingFilter=VIMScalingFilterFromString(self.effectiveDisplayScalingFilter);
        self.displayView.metalFXSharpness=(float)VIMDisplayMetalFXSharpness(editable)/100.0f;
        self.displayView.fsrSharpness=(float)VIMDisplayFSRSharpness(editable)/100.0f;
    }
    if([keys containsObject:@"DisplayRefreshRate"]&&self.machine.windowsGuest) {
        [self syncWindowsRefreshRate];
    }
    // Handle both spellings once here, including direct settings writes.
    if(([keys containsObject:@"AutoFitEnabled"]||[keys containsObject:@"DynamicResolutionEnabled"])&&self.machine.windowsGuest) {
        BOOL enabled=VIMWindowsPreferenceEnabled(editable,@"AutoFitEnabled");
        self.vmwareTools.autoFitEnabled=enabled;
        if(enabled&&self.task.running) {
            self.lastRequestedSize=NSZeroSize;
            [self scheduleResize];
        } else {
            [self.resizeTimer invalidate];
            self.resizeTimer=nil;
        }
    }
    if(([keys containsObject:@"DisplayMode"]||[keys containsObject:@"RetinaEnabled"])&&self.machine.windowsGuest) {
        BOOL nextRetina=VIMWindowsRetinaEnabled(editable);
        NSString *nextMode=VIMWindowsDisplayMode(editable);
        BOOL changed=(nextRetina!=self.retinaEnabled)||![nextMode isEqual:self.displayMode];
        self.displayMode=nextMode;
        self.retinaEnabled=nextRetina;
        if(self.task.running) {
            if(changed) {
                self.preservingPersistedAutoFitTarget=YES;
                self.lastRequestedSize=NSZeroSize;
                [self scheduleResize];
            }
            [self syncWindowsGuestDPIIfNeeded];
        }
    } else if([keys containsObject:@"AutoDisplayScalingEnabled"]&&self.machine.windowsGuest&&self.task.running) {
        [self syncWindowsGuestDPIIfNeeded];
    }
    if([keys containsObject:@"ClipboardEnabled"]||[keys containsObject:@"ClipboardSyncEnabled"]) {
        [VIMSession clipboardPreferencesChangedForMachine:self.machine];
    }
    if(([keys containsObject:@"SharedFolders"]||[keys containsObject:@"SharedFoldersEnabled"])&&self.machine.windowsGuest&&self.task.running) {
        // Revoke HTTP access immediately, even if a previous agent request is outstanding.
        if(!VIMActiveWindowsShares(editable).count)self.sharedFolderServer.folders=@[];
        self.windowsSharesRetryCount=0;
        [self.windowsSharesRetryTimer invalidate];self.windowsSharesRetryTimer=nil;
        self.windowsSharesLastError=nil;
        if(self.windowsSharesSyncInFlight)self.windowsSharesSyncPending=YES;
        else [self syncWindowsSharedFoldersWithCompletion:nil];
    }
    if([keys containsObject:@"ModernHTTPSEnabled"]&&self.machine.windowsGuest&&self.task.running) {
        if([editable[@"ModernHTTPSEnabled"] boolValue]&&self.windowsAgent.isConnected&&
           !self.windowsAgent.guestInstallerRunning&&!self.windowsTLSFixInFlight&&
           VIMGuestOSRequiresLegacyModernHTTPS(self.windowsAgent.guestOSVersion,self.windowsAgent.guestOS,self.machine.guest,self.machine.configuration)) {
            BOOL tlsEnabled=self.windowsAgent.guestTLS12RegistryEnabled||self.windowsAgent.guestTLS12Enabled;
            NSDictionary *bundled=[VIMSession bundledGuestToolsVersionInfo];
            NSString *bundledCertVer=[bundled[@"root_cert_bundle_version"] isKindOfClass:NSString.class]?bundled[@"root_cert_bundle_version"]:@"";
            NSString *guestCertVer=self.windowsAgent.guestRootCertBundleVersion?:@"";
            BOOL certsOutdated=(bundledCertVer.length>0&&![bundledCertVer isEqualToString:guestCertVer]);
            if(!tlsEnabled||certsOutdated) {
                self.windowsTLSFixAttempted=NO;
                [self applyWindowsModernHTTPSInteractive:NO window:self.window completion:nil];
            }
        }
    }
    if([keys containsObject:@"DiskGiB"]&&!self.task.running&&self.machine.URL) {
        VIMMachine *fresh=[VIMMachine loadURL:self.machine.URL error:nil];
        if(fresh)self.machine=fresh;
    }
    if(([keys containsObject:@"CPUBackend"]||[keys containsObject:@"NeptuneBackend"]||
        [keys containsObject:@"DisplayScalingFilter"]||[keys containsObject:@"DisplayRefreshRate"])&&
       self.performancePopover.shown) {
        [self refreshPerformanceHUD];
    }
}
- (void)applyModernHTTPSNotification:(NSNotification *)note {
    if(!self.machine||!note.object)return;
    BOOL matches=(note.object==self.machine)||
        ([note.object isKindOfClass:VIMMachine.class]&&[SessionKey((VIMMachine *)note.object) isEqual:SessionKey(self.machine)]);
    if(!matches)return;
    [self applyWindowsModernHTTPSInteractive:YES window:self.window completion:nil];
}
- (void)hostWorkspaceDidWake:(NSNotification *)note {
    (void)note;
    if(self.machine.windowsGuest&&self.task.running&&!self.isPaused) {
        [self scheduleWindowsGuestClockSync];
    }
}
- (void)applicationDidBecomeActive:(NSNotification *)note {
    (void)note;
    if(self.window.isKeyWindow&&self.task.running&&!self.isPaused&&!self.pauseTransitionPending) {
        self.hadKeyFocusForClipboard=YES;
        [self.displayView syncCapsLockIfNeededWithFlags:NSEvent.modifierFlags];
    }
}
- (void)applicationDidResignActive:(NSNotification *)note {
    (void)note;
    if(self.hadKeyFocusForClipboard&&self.machine.windowsGuest&&self.task.running) {
        self.lastFocusLostUptime=NSProcessInfo.processInfo.systemUptime;
        [self.windowsAgent noteFocusLost];
    }
}
- (void)scheduleWindowsGuestClockSync {
    if(!self.machine.windowsGuest||!self.task.running||self.isPaused)return;
    [self.clockSyncTimer invalidate];
    __weak VIMSession *weakSelf=self;
    self.clockSyncTimer=[NSTimer scheduledTimerWithTimeInterval:1.5 repeats:NO block:^(NSTimer *timer){
        VIMSession *s=weakSelf;
        if(!s)return;
        s.clockSyncTimer=nil;
        if(!s.task.running||s.isPaused||!s.windowsAgent.isConnected)return;
        [s.windowsAgent syncClockWithUnixSeconds:NSDate.date.timeIntervalSince1970 completion:^(BOOL ok,int64_t driftMs,NSString *err){
            VIMSession *live=weakSelf;
            if(!live)return;
            if(ok) {
                [live.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] Guest clock sync completed (drift %lld ms)\n",(long long)driftMs] dataUsingEncoding:NSUTF8StringEncoding]];
            } else if(err.length) {
                [live.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] Guest clock sync failed: %@\n",err] dataUsingEncoding:NSUTF8StringEncoding]];
            }
        }];
    }];
}
- (NSSize)storedAutoFitLogicalSize {
    NSDictionary *cfg=self.machine.editableConfiguration;
    NSNumber *w=cfg[@"AutoFitWidth"],*h=cfg[@"AutoFitHeight"];
    if(![w isKindOfClass:NSNumber.class]||![h isKindOfClass:NSNumber.class])return NSZeroSize;
    return VIMNormalizedAutoFitLogicalSize(NSMakeSize(w.doubleValue,h.doubleValue));
}
- (void)showWindowsDPISignOutBannerForDPI:(NSInteger)appliedDPI {
    if(self.diagnosticDirectory.length)return;
    NSUInteger appliedPct=(appliedDPI>=192)?200:((appliedDPI>=144)?150:((appliedDPI>=120)?125:100));
    __weak VIMSession *weakSelf=self;
    [self showWindowsBannerWithID:@"dpi-signout"
                         priority:70
                             icon:@"display"
                            title:VIMLocalized(@"session.dpi.sign-out-title", @"Windows Display Scaling Updated")
                           detail:[NSString stringWithFormat:VIMLocalized(@"session.dpi.sign-out-detail", @"Windows text size was set to %lu%% (%ld DPI). Sign out and sign back in to Windows to apply the new scaling."), (unsigned long)appliedPct, (long)appliedDPI]
                     primaryTitle:VIMLocalized(@"session.dpi.sign-out-now", @"Sign Out Now")
                    primaryAction:^{
                        VIMSession *s=weakSelf;
                        if(!s||!s.task.running||!s.windowsAgent.isConnected)return;
                        [s.windowsAgent logOffGuestWithCompletion:^(BOOL ok,NSString *err){
                            VIMSession *live=weakSelf;
                            if(!live)return;
                            if(!ok&&err.length) {
                                [live.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] Guest sign-out failed: %@\n",err] dataUsingEncoding:NSUTF8StringEncoding]];
                            }
                        }];
                    }
                   secondaryTitle:VIMLocalized(@"session.banner.later", @"Later")
                  secondaryAction:nil
                    dismissAction:nil];
}
- (void)syncWindowsGuestDPIIfNeeded {
    if(!self.machine.windowsGuest||!self.task.running||!self.windowsAgent.isConnected||self.expressState.isActive)return;
    NSDictionary *editable=self.machine.editableConfiguration;
    if(!VIMWindowsAutoDisplayScalingEnabled(editable))return;
    CGFloat backingScale=VIMEffectiveBackingScale(self.window);
    NSInteger desiredDPI=(NSInteger)VIMWindowsDesiredDPIForConfiguration(self.machine.guest,editable,self.retinaEnabled,backingScale);
    NSInteger activeDPI=self.windowsAgent.guestActiveDPI;
    if(self.windowsAgent.guestDPI==desiredDPI) {
        self.lastRequestedWindowsDPI=desiredDPI;
        if(activeDPI>0&&activeDPI!=desiredDPI) {
            if(![self hasWindowsBannerWithID:@"dpi-signout"]) {
                [self showWindowsDPISignOutBannerForDPI:desiredDPI];
            }
        } else if([self hasWindowsBannerWithID:@"dpi-signout"]) {
            [self dismissWindowsBannerWithID:@"dpi-signout" invokeDismissBlock:NO];
        }
        return;
    }
    if(self.windowsDPISyncInFlight||self.lastRequestedWindowsDPI==desiredDPI)return;
    self.windowsDPISyncInFlight=YES;
    self.lastRequestedWindowsDPI=desiredDPI;
    __weak VIMSession *weakSelf=self;
    [self.windowsAgent setGuestDPI:desiredDPI completion:^(BOOL ok,NSInteger appliedDPI,BOOL signOutRequired,NSString *err){
        VIMSession *s=weakSelf;
        if(!s)return;
        s.windowsDPISyncInFlight=NO;
        if(!ok) {
            s.lastRequestedWindowsDPI=0;
            [s.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] Windows DPI sync (%ld) failed: %@\n",(long)desiredDPI,err?:@"unknown"] dataUsingEncoding:NSUTF8StringEncoding]];
            return;
        }
        [s.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] Windows DPI updated to %ld (signOutRequired=%d)\n",(long)appliedDPI,signOutRequired] dataUsingEncoding:NSUTF8StringEncoding]];
        if(signOutRequired) {
            [s showWindowsDPISignOutBannerForDPI:appliedDPI];
        } else if([s hasWindowsBannerWithID:@"dpi-signout"]) {
            [s dismissWindowsBannerWithID:@"dpi-signout" invokeDismissBlock:NO];
        }
    }];
}
- (void)restartWindowsGuestInteractive:(BOOL)interactive {
    if(!self.machine.windowsGuest||!self.task.running)return;
    if(!self.windowsAgent.isConnected) {
        if(interactive) {
            VIMPresentError(VIMSessionError(VIMLocalized(@"session.tls.agent-not-connected.title", @"Windows Guest Agent Not Connected")),self.window?:NSApp.mainWindow);
        }
        return;
    }
    __weak VIMSession *weakSelf=self;
    [self.windowsAgent requestRestartWithCompletion:^(BOOL ok,NSString *errorMessage){
        VIMSession *s=weakSelf;
        if(!s)return;
        if(ok) {
            [s dismissWindowsBannerWithID:@"tls-reboot" invokeDismissBlock:NO];
            [s.log writeData:[@"\n[ChimeraVM] Requested graceful Windows restart via Guest Agent\n" dataUsingEncoding:NSUTF8StringEncoding]];
        } else {
            [s.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] Guest restart request failed: %@\n",errorMessage?:@"unknown"] dataUsingEncoding:NSUTF8StringEncoding]];
            if(interactive&&errorMessage.length)VIMPresentError(VIMSessionError(errorMessage),s.window?:NSApp.mainWindow);
        }
    }];
}
- (void)applyWindowsModernHTTPSInteractive:(BOOL)interactive {
    [self applyWindowsModernHTTPSInteractive:interactive window:self.window completion:nil];
}
- (void)applyWindowsModernHTTPSInteractive:(BOOL)interactive
                                    window:(nullable NSWindow *)presentWindow
                                completion:(void (^_Nullable)(BOOL ok,NSString *_Nullable message))completion {
    if(!self.machine.windowsGuest){if(completion)completion(NO,nil);return;}
    NSWindow *hostWindow=presentWindow?:self.window?:NSApp.mainWindow;
    if(!self.task.running) {
        NSString *msg=VIMLocalized(@"session.tls.start-vm-detail", @"Start this Windows virtual machine before applying Modern HTTPS (TLS 1.2 and Root CA) settings.");
        if(interactive) {
            NSAlert *alert=[NSAlert new];
            alert.messageText=VIMLocalized(@"session.tls.start-vm-title", @"Start Virtual Machine First");
            alert.informativeText=msg;
            [alert addButtonWithTitle:VIMLocalized(@"common.ok", @"OK")];
            VIMPresentAlert(alert,hostWindow,nil);
        }
        if(completion)completion(NO,msg);
        return;
    }
    if(!self.windowsAgent.isConnected) {
        NSString *msg=VIMLocalized(@"session.tls.agent-not-connected.detail", @"Mount the Guest Tools disc and run Setup.exe in Windows to enable Modern HTTPS.");
        if(!interactive){if(completion)completion(NO,msg);return;}
        NSAlert *alert=[NSAlert new];
        alert.messageText=VIMLocalized(@"session.tls.agent-not-connected.title", @"Windows Guest Agent Not Connected");
        alert.informativeText=msg;
        [alert addButtonWithTitle:VIMLocalized(@"session.tls.mount-tools-cd", @"Mount Guest Tools CD")];
        [alert addButtonWithTitle:VIMLocalized(@"common.cancel", @"Cancel")];
        VIMPresentAlert(alert,hostWindow,^(NSModalResponse response){
            if(response!=NSAlertFirstButtonReturn){if(completion)completion(NO,nil);return;}
            [self mountGuestToolsWithCompletion:^(NSString *isoPath,NSUInteger slot,NSError *error){
                if(error){VIMPresentError(error,hostWindow);if(completion)completion(NO,error.localizedDescription);return;}
                NSAlert *done=[NSAlert new];
                done.messageText=VIMLocalized(@"session.guest-tools-cd-inserted", @"Guest Tools CD Inserted");
                done.informativeText=VIMLocalized(@"session.tls.manual-instructions", @"Open the ChimeraVM Tools drive in Windows Explorer and run Setup.exe to enable TLS 1.2 and update root certificates.");
                [done addButtonWithTitle:VIMLocalized(@"common.ok", @"OK")];
                VIMPresentAlert(done,hostWindow,nil);
                if(completion)completion(NO,nil);
            }];
        });
        return;
    }
    if(self.windowsTLSFixInFlight){if(completion)completion(NO,nil);return;}
    self.windowsTLSFixInFlight=YES;
    self.windowsTLSFixAttempted=YES;
    __weak VIMSession *weakSelf=self;
    [self.windowsAgent applyTLSFixWithCompletion:^(BOOL ok,BOOL tls12Enabled,BOOL rebootRequired,NSString *err){
        VIMSession *s=weakSelf;
        if(!s){if(completion)completion(ok,err);return;}
        s.windowsTLSFixInFlight=NO;
        [s persistWindowsGuestToolsStatus];
        [s.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] Apply Modern HTTPS: ok=%d tls12=%d reboot=%d err=%@\n",ok,tls12Enabled,rebootRequired,err?:@""] dataUsingEncoding:NSUTF8StringEncoding]];
        if(ok) {
            NSString *detailMsg=rebootRequired
                ?VIMLocalized(@"session.tls.applied.reboot-detail", @"TLS 1.2 and trusted root certificates were updated in Windows. Restart Windows for all apps to use the new settings.")
                :VIMLocalized(@"session.tls.applied.detail", @"TLS 1.2 and trusted root certificates are now enabled in Windows.");
            if(completion)completion(YES,detailMsg);
            if(interactive) {
                NSAlert *alert=[NSAlert new];
                alert.messageText=VIMLocalized(@"session.tls.applied.title", @"Modern HTTPS Enabled");
                alert.informativeText=detailMsg;
                if(rebootRequired) {
                    [alert addButtonWithTitle:VIMLocalized(@"session.banner.restart-now", @"Restart Now")];
                    [alert addButtonWithTitle:VIMLocalized(@"session.banner.later", @"Later")];
                    VIMPresentAlert(alert,hostWindow,^(NSModalResponse response){
                        if(response==NSAlertFirstButtonReturn) {
                            [s restartWindowsGuestInteractive:YES];
                        } else if(!s.diagnosticDirectory.length) {
                            [s showWindowsTLSRebootBanner];
                        }
                    });
                } else {
                    [alert addButtonWithTitle:VIMLocalized(@"common.ok", @"OK")];
                    VIMPresentAlert(alert,hostWindow,nil);
                }
            } else if(rebootRequired&&!s.diagnosticDirectory.length) {
                [s showWindowsTLSRebootBanner];
            }
        } else {
            if(completion)completion(NO,err);
            if(interactive) {
                NSAlert *alert=[NSAlert new];
                alert.alertStyle=NSAlertStyleWarning;
                alert.messageText=VIMLocalized(@"session.tls.failed.title", @"Modern HTTPS Could Not Be Applied Automatically");
                alert.informativeText=[NSString stringWithFormat:VIMLocalized(@"session.tls.failed.detail", @"%@\n\nYou can mount the Guest Tools disc and run Setup.exe inside Windows."),err?:VIMLocalized(@"session.tls.failed.unknown", @"The guest agent could not apply the TLS 1.2 configuration.")];
                [alert addButtonWithTitle:VIMLocalized(@"session.tls.mount-tools-cd", @"Mount Guest Tools CD")];
                [alert addButtonWithTitle:VIMLocalized(@"common.cancel", @"Cancel")];
                VIMPresentAlert(alert,hostWindow,^(NSModalResponse response){
                    if(response==NSAlertFirstButtonReturn) {
                        [s mountGuestToolsWithCompletion:^(NSString *isoPath,NSUInteger slot,NSError *mountErr){
                            if(mountErr)VIMPresentError(mountErr,hostWindow);
                        }];
                    }
                });
            }
        }
    }];
}
- (void)showWindowsTLSRebootBanner {
    __weak VIMSession *weakSelf=self;
    [self showWindowsBannerWithID:@"tls-reboot"
                         priority:80
                             icon:@"lock.shield"
                            title:VIMLocalized(@"session.tls.applied.title", @"Modern HTTPS Enabled")
                           detail:VIMLocalized(@"session.tls.applied.reboot-detail", @"TLS 1.2 and trusted root certificates were updated in Windows. Restart Windows for all apps to use the new settings.")
                     primaryTitle:VIMLocalized(@"session.banner.restart-now", @"Restart Now")
                    primaryAction:^{
                        VIMSession *s=weakSelf;
                        if(s)[s restartWindowsGuestInteractive:YES];
                    }
                   secondaryTitle:nil
                  secondaryAction:nil
                    dismissAction:nil];
}
- (BOOL)hasWindowsBannerWithID:(NSString *)bannerID {
    if(!bannerID.length)return NO;
    if([self.activeBannerItem.bannerID isEqualToString:bannerID])return YES;
    for(VIMSessionBannerItem *item in self.bannerQueue) {
        if([item.bannerID isEqualToString:bannerID])return YES;
    }
    return NO;
}
- (void)detachActiveBannerAccessory {
    if(self.windowsBannerController&&self.window) {
        NSUInteger idx=[self.window.titlebarAccessoryViewControllers indexOfObjectIdenticalTo:self.windowsBannerController];
        if(idx!=NSNotFound) {
            self.suppressBannerResize=YES;
            [self.window removeTitlebarAccessoryViewControllerAtIndex:idx];
            self.suppressBannerResize=NO;
        }
    }
    self.windowsBannerController=nil;
    self.activeBannerItem=nil;
}
- (void)presentBannerItem:(VIMSessionBannerItem *)item {
    if(!item||!self.window||!self.task.running||self.diagnosticDirectory.length)return;
    [self detachActiveBannerAccessory];
    VIMSessionBannerAccessoryController *controller=[[VIMSessionBannerAccessoryController alloc] initWithBannerItem:item];
    NSString *bannerID=item.bannerID;
    __weak VIMSession *weakSelf=self;
    controller.onPrimary=^{
        VIMSession *s=weakSelf;
        if(!s)return;
        dispatch_block_t action=item.primaryBlock;
        [s dismissWindowsBannerWithID:bannerID invokeDismissBlock:NO];
        if(action)action();
        if(s.window.isKeyWindow&&s.displayView&&!s.window.attachedSheet&&!s.expressInputLocked)[s.window makeFirstResponder:s.displayView];
    };
    controller.onSecondary=^{
        VIMSession *s=weakSelf;
        if(!s)return;
        dispatch_block_t action=item.secondaryBlock;
        [s dismissWindowsBannerWithID:bannerID invokeDismissBlock:NO];
        if(action)action();
        if(s.window.isKeyWindow&&s.displayView&&!s.window.attachedSheet&&!s.expressInputLocked)[s.window makeFirstResponder:s.displayView];
    };
    controller.onDismiss=^{
        VIMSession *s=weakSelf;
        if(!s)return;
        [s dismissWindowsBannerWithID:bannerID invokeDismissBlock:YES];
        if(s.window.isKeyWindow&&s.displayView&&!s.window.attachedSheet&&!s.expressInputLocked)[s.window makeFirstResponder:s.displayView];
    };
    self.activeBannerItem=item;
    self.windowsBannerController=controller;
    self.suppressBannerResize=YES;
    [self.window addTitlebarAccessoryViewController:controller];
    self.suppressBannerResize=NO;
}
- (void)insertBannerIntoQueue:(VIMSessionBannerItem *)item {
    if(!self.bannerQueue)self.bannerQueue=[NSMutableArray new];
    NSUInteger insertIdx=self.bannerQueue.count;
    for(NSUInteger i=0;i<self.bannerQueue.count;i++) {
        if(item.priority>self.bannerQueue[i].priority){insertIdx=i;break;}
    }
    [self.bannerQueue insertObject:item atIndex:insertIdx];
}
- (void)dismissWindowsBannerWithID:(NSString *)bannerID invokeDismissBlock:(BOOL)invokeDismissBlock {
    if(!bannerID.length)return;
    if([self.activeBannerItem.bannerID isEqualToString:bannerID]) {
        dispatch_block_t dismissBlock=invokeDismissBlock?self.activeBannerItem.dismissBlock:nil;
        [self detachActiveBannerAccessory];
        if(dismissBlock)dismissBlock();
        if(self.bannerQueue.count>0&&self.task.running&&!self.diagnosticDirectory.length) {
            VIMSessionBannerItem *next=self.bannerQueue.firstObject;
            [self.bannerQueue removeObjectAtIndex:0];
            [self presentBannerItem:next];
        }
        return;
    }
    for(NSInteger i=(NSInteger)self.bannerQueue.count-1;i>=0;i--) {
        if([self.bannerQueue[(NSUInteger)i].bannerID isEqualToString:bannerID]) {
            [self.bannerQueue removeObjectAtIndex:(NSUInteger)i];
        }
    }
}
- (void)dismissAllWindowsBanners {
    [self.bannerQueue removeAllObjects];
    [self detachActiveBannerAccessory];
}
- (void)showWindowsBannerWithID:(NSString *)bannerID
                       priority:(NSInteger)priority
                           icon:(NSString *)symbolName
                          title:(NSString *)title
                         detail:(NSString *)detail
                   primaryTitle:(nullable NSString *)primaryTitle
                  primaryAction:(nullable dispatch_block_t)primaryAction
                 secondaryTitle:(nullable NSString *)secondaryTitle
                secondaryAction:(nullable dispatch_block_t)secondaryAction
                  dismissAction:(nullable dispatch_block_t)dismissAction {
    if(!bannerID.length||!self.window||!self.task.running||self.diagnosticDirectory.length)return;
    if(self.expressState.isActive&&![bannerID hasPrefix:@"express-"])return;
    VIMSessionBannerItem *item=[VIMSessionBannerItem new];
    item.bannerID=bannerID;
    item.priority=priority;
    item.icon=symbolName?:@"info.circle";
    item.title=title?:@"";
    item.detail=detail?:@"";
    item.primaryTitle=primaryTitle;
    item.primaryBlock=primaryAction;
    item.secondaryTitle=secondaryTitle;
    item.secondaryBlock=secondaryAction;
    item.dismissBlock=dismissAction;
    // Deduplicate queued entries with the same bannerID.
    for(NSInteger i=(NSInteger)self.bannerQueue.count-1;i>=0;i--) {
        if([self.bannerQueue[(NSUInteger)i].bannerID isEqualToString:bannerID]) {
            [self.bannerQueue removeObjectAtIndex:(NSUInteger)i];
        }
    }
    if(!self.activeBannerItem||[self.activeBannerItem.bannerID isEqualToString:bannerID]) {
        [self presentBannerItem:item];
        return;
    }
    if(item.priority>self.activeBannerItem.priority) {
        VIMSessionBannerItem *preempted=self.activeBannerItem;
        [self insertBannerIntoQueue:preempted];
        [self presentBannerItem:item];
        return;
    }
    [self insertBannerIntoQueue:item];
}
- (void)promptToEjectWindowsInstallerISOIfNeeded {
    if(!self.machine.windowsGuest||!self.task.running||self.windowsInstallerEjectPrompted||self.diagnosticDirectory.length)return;
    NSString *slot0Path=self.insertedMediaPath;
    if(!slot0Path.length||[self.insertedMediaFormat isEqual:@"dmg"])return;
    if([VIMSession isGuestToolsISOPath:slot0Path])return;
    self.windowsInstallerEjectPrompted=YES;
    __weak VIMSession *weakSelf=self;
    [self showWindowsBannerWithID:@"installer-iso"
                         priority:40
                             icon:@"opticaldisc"
                            title:VIMLocalized(@"session.installer-iso.title", @"Installer Disc Still Connected")
                           detail:[NSString stringWithFormat:VIMLocalized(@"session.installer-iso.detail", @"“%@” is still connected to CD/DVD drive 1. Eject it so future restarts boot straight into Windows."),slot0Path.lastPathComponent]
                     primaryTitle:VIMLocalized(@"session.installer-iso.eject", @"Eject Disc")
                    primaryAction:^{
                        VIMSession *s=weakSelf;
                        if(s)[VIMSession ejectImageForMachine:s.machine slot:0 window:s.window];
                    }
                   secondaryTitle:nil
                  secondaryAction:nil
                    dismissAction:nil];
}
+ (nullable NSDictionary<NSString *, id> *)readPersistedGuestToolsStatusForMachine:(VIMMachine *)machine {
    if(!machine.URL)return nil;
    NSURL *url=[machine.URL URLByAppendingPathComponent:@"State/GuestToolsStatus.plist"];
    NSDictionary *dict=[NSDictionary dictionaryWithContentsOfURL:url];
    return [dict isKindOfClass:NSDictionary.class]?dict:nil;
}
- (nullable NSDictionary<NSString *, id> *)readPersistedGuestToolsStatus {
    return [VIMSession readPersistedGuestToolsStatusForMachine:self.machine];
}
- (BOOL)hasWindowsGuestToolsInstalledRecord {
    NSDictionary *persisted=[self readPersistedGuestToolsStatus];
    if(!persisted)return NO;
    if([persisted[@"InstalledOnce"] boolValue])return YES;
    NSString *drv=[persisted[@"DriverVersion"] isKindOfClass:NSString.class]?persisted[@"DriverVersion"]:@"";
    NSString *agt=[persisted[@"AgentVersion"] isKindOfClass:NSString.class]?persisted[@"AgentVersion"]:@"";
    return drv.length>0||agt.length>0;
}
- (BOOL)isWindowsOSInstallerISOMountedInSlot0 {
    if(self.insertedMediaPath.length&&![self.insertedMediaFormat isEqual:@"dmg"]&&
       ![VIMSession isGuestToolsISOPath:self.insertedMediaPath]) {
        return YES;
    }
    NSDictionary *slot0=[VIMSession imageRecordForMachine:self.machine slot:0];
    NSString *slot0Path=[slot0[@"Path"] isKindOfClass:NSString.class]?slot0[@"Path"]:@"";
    NSString *slot0Fmt=[slot0[@"Format"] isKindOfClass:NSString.class]?slot0[@"Format"]:nil;
    if(slot0Path.length&&![slot0Fmt isEqual:@"dmg"]&&![slot0Path.pathExtension.lowercaseString isEqualToString:@"dmg"]&&
       ![VIMSession isGuestToolsISOPath:slot0Path]) {
        return YES;
    }
    return NO;
}
- (BOOL)isWindowsWDDMGraphicsActive {
    if(!self.machine.windowsGuest||![self.launchedWindowsGPU isEqual:@"virtio-gpu"])return NO;
    NSDictionary *cursorDiag=[self.displayView cursorDiagnostics];
    return [cursorDiag[@"GlyphUpdates"] unsignedIntegerValue]>0;
}
- (void)scheduleWindowsGuestToolsFirstRunPrompt {
    [self.windowsGuestToolsPromptTimer invalidate];
    self.windowsGuestToolsPromptTimer=nil;
    if(!self.machine.windowsGuest||!self.task.running||self.diagnosticDirectory.length||
       self.windowsGuestToolsBannerDismissed||self.machine.guestToolsFirstRunPromptDismissed)return;
    if([self hasWindowsGuestToolsInstalledRecord])return;
    if([self isWindowsOSInstallerISOMountedInSlot0])return;
    __weak VIMSession *weakSelf=self;
    self.windowsGuestToolsPromptTimer=[NSTimer scheduledTimerWithTimeInterval:45.0 repeats:NO block:^(NSTimer *timer){
        VIMSession *s=weakSelf;
        if(!s)return;
        s.windowsGuestToolsPromptTimer=nil;
        if(!s.task.running||s.isPaused||s.windowsAgent.isConnected||s.windowsGuestToolsBannerDismissed||
           s.machine.guestToolsFirstRunPromptDismissed||s.diagnosticDirectory.length)return;
        if([s hasWindowsGuestToolsInstalledRecord])return;
        if([s isWindowsOSInstallerISOMountedInSlot0])return;
        if([s isWindowsWDDMGraphicsActive])return;
        for(NSDictionary *img in [VIMSession connectedImagesForMachine:s.machine]) {
            if([VIMSession isGuestToolsISOPath:img[@"Path"]])return;
        }
        [s showWindowsBannerWithID:@"guest-tools-firstrun"
                          priority:30
                              icon:@"opticaldisc"
                             title:VIMLocalized(@"session.guest-tools-banner.title", @"Install Guest Tools")
                            detail:VIMLocalized(@"session.guest-tools-banner.detail", @"Install Guest Tools for 3D graphics, clipboard sharing, shared folders, and drag-and-drop.")
                      primaryTitle:VIMLocalized(@"menu.install-guest-tools", @"Install Guest Tools…")
                     primaryAction:^{
                         VIMSession *live=weakSelf;
                         if(live)[live installGuestTools:live];
                     }
                    secondaryTitle:nil
                   secondaryAction:nil
                     dismissAction:^{
                         VIMSession *live=weakSelf;
                         if(!live)return;
                         live.windowsGuestToolsBannerDismissed=YES;
                         if([live.machine respondsToSelector:@selector(saveSettings:error:)])
                             [live.machine saveSettings:@{@"GuestToolsFirstRunPromptDismissed":@YES} error:nil];
                     }];
    }];
}
- (void)revealSharedFolderFromMenu:(NSMenuItem *)sender {
    NSString *path=[sender.representedObject isKindOfClass:NSString.class]?sender.representedObject:nil;
    if(!path.length||![NSFileManager.defaultManager fileExistsAtPath:path])return;
    [NSWorkspace.sharedWorkspace activateFileViewerSelectingURLs:@[[NSURL fileURLWithPath:path]]];
}
- (void)retryWindowsSharedFolders:(id)sender {
    (void)sender;
    if(!self.machine.windowsGuest||!self.task.running)return;
    self.windowsSharesRetryCount=0;
    [self.windowsSharesRetryTimer invalidate];self.windowsSharesRetryTimer=nil;
    self.windowsSharesLastError=nil;
    [self syncWindowsSharedFoldersWithCompletion:^(BOOL ok,NSString *err){
        if(!ok&&err.length)VIMPresentError(VIMSessionError(err),self.window);
    }];
}
- (void)addSharedFolderQuickAction:(id)sender {
    (void)sender;
    if(!self.machine.windowsGuest)return;
    NSOpenPanel *panel=[NSOpenPanel openPanel];
    panel.canChooseDirectories=YES;
    panel.canChooseFiles=NO;
    panel.allowsMultipleSelection=NO;
    panel.prompt=VIMLocalized(@"session.sharing.add-button", @"Share");
    panel.message=VIMLocalized(@"session.sharing.choose-folder-message", @"Choose a folder on this Mac to share with Windows (mounted on Z:).");
    [panel beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(response!=NSModalResponseOK||!panel.URL.isFileURL)return;
        [self commitSharingEdit:VIMAddSharedFolder(panel.URL)];
    }];
}
- (void)startWindowsGuestAgent {
    if(!self.machine.windowsGuest||!self.task.running||self.windowsAgent)return;
    NSDictionary *settings=self.machine.editableConfiguration;
    self.clipboardSharingEnabled=VIMWindowsPreferenceEnabled(settings,@"ClipboardSyncEnabled");
    self.windowsAgentWasConnected=NO;
    VIMWindowsGuestAgent *agent=[VIMWindowsGuestAgent new];
    agent.devRpcAllowed=(self.diagnosticDirectory.length>0);
    self.windowsAgent=agent;
    __weak VIMSession *weakSelf=self;
    agent.exchangeAllowed=^BOOL{
        VIMSession *s=weakSelf;
        if(!s||!s.task.running||s.displayView.displaySleeping||!s.clipboardSharingEnabled)return NO;
        if(s.windowsDiagnosticClipboardBypass)return YES;
        if(s.expressInputLocked)return NO;
        return NSApp.active&&s.window.keyWindow;
    };
    agent.receiveAllowed=^BOOL{
        VIMSession *s=weakSelf;
        if(!s||!s.task.running||s.displayView.displaySleeping||!s.clipboardSharingEnabled)return NO;
        if(s.windowsDiagnosticClipboardBypass)return YES;
        if(s.expressInputLocked)return NO;
        if(NSApp.active&&s.window.keyWindow)return YES;
        NSTimeInterval grace=s.windowsAgent.clipboardReceiveGraceInterval;
        if(grace>0.0&&s.lastFocusLostUptime>0.0)
            return (NSProcessInfo.processInfo.systemUptime-s.lastFocusLostUptime)<=grace;
        return NO;
    };
    agent.onExpressEvent=^(NSDictionary<NSString *, id> *event){
        VIMSession *s=weakSelf;
        if(!s||!s.task.running||!s.expressState||!s.expressState.isActive)return;
        [s handleIncomingExpressEvent:event];
    };
    agent.onDropProgress=^(NSString *dropID,uint64_t bytesTransferred,uint64_t totalBytes,NSString *currentName){
        [weakSelf updateFileTransferProgressForDropID:dropID bytesTransferred:bytesTransferred totalBytes:totalBytes currentName:currentName];
    };
    agent.statusDidChange=^{
        VIMSession *s=weakSelf;
        if(!s||!s.task.running)return;
        BOOL wasConnected=s.windowsAgentWasConnected;
        BOOL nowConnected=s.windowsAgent.isConnected;
        s.windowsAgentWasConnected=nowConnected;
        s.guestIPAddresses=s.windowsAgent.guestIPAddresses;
        [s refreshGuestStatus];
        [NSNotificationCenter.defaultCenter postNotificationName:@"VIMNetworkChanged" object:s.machine];
        if(nowConnected) {
            [s stopBootMenuKeyInjection];
            [s.windowsGuestToolsPromptTimer invalidate];s.windowsGuestToolsPromptTimer=nil;
            [s dismissWindowsBannerWithID:@"guest-tools-firstrun" invokeDismissBlock:NO];
            BOOL installerRunning=s.windowsAgent.guestInstallerRunning;
            if(s.windowsInstallerWasRunning&&!installerRunning) {
                s.guestToolsISOMountedThisBoot=NO;
                s.windowsToolsUpdateChecked=NO;
            }
            s.windowsInstallerWasRunning=installerRunning;
            [s persistWindowsGuestToolsStatus];
            if(!wasConnected) {
                [s scheduleWindowsGuestClockSync];
                if(!s.expressState.isActive)[s promptToEjectWindowsInstallerISOIfNeeded];
                [s.windowsAgent sendSetMouseAccel:!s.machine.relativeMouseRawInputEnabled];
                [s syncWindowsRefreshRate];
                if([s.launchedWindowsGPU isEqual:@"virtio-gpu"] && s.dynamicResolutionEnabled) {
                    // The guest driver initially commits its 1024x768
                    // fallback. Reassert the real window target once the
                    // agent is up so QEMU can deliver a fresh display event
                    // even though the dimensions match lastRequestedSize.
                    s.lastRequestedSize=NSZeroSize;
                    [s scheduleResize];
                }
            }
            if(s.expressState.isActive) {
                [s handleExpressAgentStatusUpdate];
            } else if((installerRunning||s.windowsAgent.guestUpdatesPending)&&s.expressInstallCleanupTimer) {
                [s.expressInstallCleanupTimer invalidate];
                s.expressInstallCleanupTimer=nil;
            } else if(!installerRunning&&!s.windowsAgent.guestUpdatesPending&&!s.expressInstallCleanupDone&&!s.expressInstallCleanupInFlight&&!s.expressInstallCleanupTimer&&
                      [s.machine.configuration[@"InstallState"] isEqual:@"express-installing"]) {
                s.expressInstallCleanupTimer=[NSTimer scheduledTimerWithTimeInterval:15.0 repeats:NO block:^(NSTimer *timer){
                    (void)timer;
                    VIMSession *live=weakSelf;
                    if(!live)return;
                    live.expressInstallCleanupTimer=nil;
                    if(!live.task.running||!live.windowsAgent.isConnected||
                       live.windowsAgent.guestInstallerRunning||live.windowsAgent.guestUpdatesPending||live.expressInstallCleanupDone||live.expressInstallCleanupInFlight||
                       ![live.machine.configuration[@"InstallState"] isEqual:@"express-installing"])return;
                    live.expressInstallCleanupInFlight=YES;
                    void (^writeLog)(NSString *)=^(NSString *msg){
                        if(live.log&&msg.length)[live.log writeData:[msg dataUsingEncoding:NSUTF8StringEncoding]];
                    };
                    void (^finalizeExpress)(void)=^{
                        live.expressInstallCleanupInFlight=NO;
                        NSError *cleanupErr=nil;
                        if([live.machine completeWindowsExpressInstall:&cleanupErr]) {
                            live.expressInstallCleanupDone=YES;
                            [live dismissWindowsBannerWithID:@"express-manual" invokeDismissBlock:NO];
                            writeLog(@"\n[ChimeraVM] Express setup completed (vag-agent ready); retired temporary setup media.\n");
                        } else if(cleanupErr) {
                            writeLog([NSString stringWithFormat:@"\n[ChimeraVM] Express setup cleanup deferred: %@\n",cleanupErr.localizedDescription]);
                        }
                    };
                    void (^ejectFloppyThenFinalize)(void)=^{
                        if(live.expressFloppyAttached) {
                            live.expressFloppyAttached=NO;
                            [live.control execute:@"eject" arguments:@{@"id":@"express-floppy-device",@"force":@YES} completion:^(id ignored2,NSError *ejectErr2){
                                (void)ignored2;
                                if(ejectErr2)writeLog([NSString stringWithFormat:@"\n[ChimeraVM] Warning: QMP eject of express-floppy-device failed: %@\n",ejectErr2.localizedDescription]);
                                finalizeExpress();
                            }];
                        } else {
                            finalizeExpress();
                        }
                    };
                    if(live.expressSetupISOAttached) {
                        live.expressSetupISOAttached=NO;
                        [live.control execute:@"eject" arguments:@{@"id":@"express-setup-device",@"force":@YES} completion:^(id ignored,NSError *ejectErr){
                            (void)ignored;
                            if(ejectErr)writeLog([NSString stringWithFormat:@"\n[ChimeraVM] Warning: QMP eject of express-setup-device failed: %@\n",ejectErr.localizedDescription]);
                            ejectFloppyThenFinalize();
                        }];
                    } else {
                        ejectFloppyThenFinalize();
                    }
                }];
            }
            if(!s.expressState.isActive) {
                [s syncWindowsGuestDPIIfNeeded];
                [s applyDeferredWindowsModernHTTPSCheck];
            }
        }
        if(nowConnected&&!s.expressState.isActive) {
            [s evaluateVirtioFSStateAndBanners];
        }
        if(nowConnected&&!s.windowsSharesSyncInFlight) {
            NSArray *folders=VIMActiveWindowsShares(s.machine.editableConfiguration);
            NSString *transport=[s effectiveSharedFolderTransport];
            NSString *vfsState=[s effectiveVirtioFSState];
            BOOL retryGuarded=(s.windowsSharesRetryTimer!=nil||s.windowsSharesRetryCount>0);
            if([transport isEqual:@"virtiofs"]) {
                NSUInteger validShareCount=[s qmpVirtioFSSharesPayloadFromConfigFolders:folders].count;
                NSInteger vfsCount=s.windowsAgent.virtioFsShareCount;
                BOOL countMismatch=(vfsCount>=0&&(NSUInteger)vfsCount!=validShareCount);
                BOOL stateMismatch=(validShareCount>0&&[vfsState isEqual:@"idle"])||
                    (validShareCount==0&&[vfsState isEqual:@"active"]);
                BOOL needsVirtioSync=s.windowsSharesSyncPending||
                    ((stateMismatch||countMismatch)&&!retryGuarded);
                if(needsVirtioSync) {
                    [s syncWindowsSharedFoldersWithCompletion:nil];
                }
            } else if([transport isEqual:@"webdav"]) {
                BOOL shouldMount=folders.count>0&&s.sharedFolderServer.port>0&&s.networkLinkConnected&&[VIMNetworkMode(s.machine.configuration) isEqual:@"shared"];
                BOOL isMounted=s.windowsAgent.mountedDrive.length>0;
                if(s.windowsSharesSyncPending||(shouldMount!=isMounted&&!retryGuarded)) {
                    [s syncWindowsSharedFoldersWithCompletion:nil];
                }
            }
        }
        if(!nowConnected) {
            s.windowsToolsUpdateChecked=NO;
            s.windowsToolsCheckedVersion=nil;
            s.windowsInstallerWasRunning=NO;
            [s.expressInstallCleanupTimer invalidate];
            s.expressInstallCleanupTimer=nil;
            [s.expressLogonCompleteGraceTimer invalidate];
            s.expressLogonCompleteGraceTimer=nil;
        } else {
            NSString *agentVer=s.windowsAgent.agentVersion?:@"";
            NSString *driverVer=s.windowsAgent.driverVersion?:@"";
            if(agentVer.length||driverVer.length) {
                NSString *reported=[NSString stringWithFormat:@"%@|%@",driverVer,agentVer];
                if(s.windowsToolsUpdateChecked&&![s.windowsToolsCheckedVersion isEqualToString:reported]) {
                    s.windowsToolsUpdateChecked=NO;
                }
                if(!s.expressState.isActive&&!s.windowsToolsUpdateChecked&&!s.windowsAgent.guestInstallerRunning) {
                    [s checkWindowsGuestToolsVersion];
                }
            }
        }
        if(nowConnected&&!s.pointerDeviceSynced) {
            s.pointerDeviceSynced=YES;
            [s selectPointerDevice];
        }
    };
    NSError *err=nil;
    if(![agent startWithSocketPath:[self.runtimeDirectory stringByAppendingPathComponent:@"win-agent"] error:&err]) {
        [self.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] Windows Guest Agent socket connect deferred: %@\n",err.localizedDescription] dataUsingEncoding:NSUTF8StringEncoding]];
    }
}
+ (nullable NSDictionary<NSString *, id> *)bundledGuestToolsVersionInfo {
    NSMutableArray<NSString *> *candidates=[NSMutableArray new];
    NSString *bundled=[NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:@"Runtime/GuestToolsVersion.json"];
    if(bundled.length)[candidates addObject:bundled];
    NSString *root=VIMDevelopmentSourceRoot();
    if(root.length) {
        for(NSString *name in @[@"ChimeraVMTools.version.json",@"VirtualAeroGlassTools.version.json"]) {
            [candidates addObject:[[root stringByAppendingPathComponent:@"Build/Win7-Drivers"] stringByAppendingPathComponent:name]];
            [candidates addObject:[[root stringByAppendingPathComponent:@"Source/Build/Win7-Drivers"] stringByAppendingPathComponent:name]];
        }
    }
    for(NSString *path in candidates) {
        NSData *data=[NSData dataWithContentsOfFile:path];
        if(!data.length)continue;
        id obj=[NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        if([obj isKindOfClass:NSDictionary.class])return obj;
    }
    return nil;
}
- (nullable NSDictionary<NSString *, id> *)bundledGuestToolsVersionInfo {
    return [VIMSession bundledGuestToolsVersionInfo];
}
- (void)persistWindowsGuestToolsStatus {
    if(!self.machine.windowsGuest||!self.machine.URL||!self.windowsAgent.isConnected)return;
    NSString *agentVer=self.windowsAgent.agentVersion?:@"";
    NSString *driverVer=self.windowsAgent.driverVersion?:@"";
    NSString *osVer=self.windowsAgent.guestOSVersion?:@"";
    NSString *rootCertVer=self.windowsAgent.guestRootCertBundleVersion?:@"";
    BOOL tls12=(self.windowsAgent.guestTLS12RegistryEnabled||self.windowsAgent.guestTLS12Enabled);
    NSDictionary *existingPersisted=[self readPersistedGuestToolsStatus];
    NSMutableDictionary *snapshot=[NSMutableDictionary new];
    snapshot[@"InstalledOnce"]=@YES;
    if(agentVer.length)snapshot[@"AgentVersion"]=agentVer;
    if(driverVer.length)snapshot[@"DriverVersion"]=driverVer;
    if(osVer.length)snapshot[@"GuestOSVersion"]=osVer;
    snapshot[@"TLS12Enabled"]=@(tls12);
    snapshot[@"KB3140245Present"]=@(self.windowsAgent.guestKB3140245Present);
    snapshot[@"KB4019276Present"]=@(self.windowsAgent.guestKB4019276Present);
    snapshot[@"KB4474419Present"]=@(self.windowsAgent.guestKB4474419Present);
    snapshot[@"KB4490628Present"]=@(self.windowsAgent.guestKB4490628Present);
    if([existingPersisted[@"PendingGuestToolsVirtioFsInstall"] boolValue]) {
        snapshot[@"PendingGuestToolsVirtioFsInstall"]=@YES;
    }
    if(rootCertVer.length)snapshot[@"RootCertBundleVersion"]=rootCertVer;
    if(self.lastPersistedGuestToolsSnapshot&&[self.lastPersistedGuestToolsSnapshot isEqualToDictionary:snapshot])return;
    self.lastPersistedGuestToolsSnapshot=[snapshot copy];
    snapshot[@"UpdatedAt"]=NSDate.date;
    NSData *plist=[NSPropertyListSerialization dataWithPropertyList:snapshot format:NSPropertyListXMLFormat_v1_0 options:0 error:NULL];
    if(plist)[plist writeToURL:[self.machine.URL URLByAppendingPathComponent:@"State/GuestToolsStatus.plist"] options:NSDataWritingAtomic error:NULL];
}
- (NSDictionary<NSString *, id> *)guestToolsUpdateState {
    NSDictionary *bundled=[self bundledGuestToolsVersionInfo];
    if(!bundled)return @{@"Bundled":@{},@"Available":@NO,@"Signature":@""};
    NSString *bundledAgent=[bundled[@"agent_version"] isKindOfClass:NSString.class]?bundled[@"agent_version"]:@"";
    NSString *bundledDriver=[bundled[@"driver_version"] isKindOfClass:NSString.class]?bundled[@"driver_version"]:@"";
    NSString *guestAgent=self.windowsAgent.agentVersion?:@"";
    NSString *guestDriver=self.windowsAgent.driverVersion?:@"";
    BOOL agentOutdated=bundledAgent.length&&guestAgent.length&&
        ([VIMUpdateChecker compareVersion:bundledAgent toVersion:guestAgent]==NSOrderedDescending);
    BOOL driverMissing=self.windowsAgent.isConnected&&bundledDriver.length&&!guestDriver.length&&
        (!self.launchedWindowsGPU.length||[self.launchedWindowsGPU isEqual:@"virtio-gpu"]);
    BOOL driverOutdated=driverMissing||(bundledDriver.length&&guestDriver.length&&
        ([VIMUpdateChecker compareVersion:bundledDriver toVersion:guestDriver]==NSOrderedDescending));
    NSString *sig=[NSString stringWithFormat:@"%@|%@",bundledDriver,bundledAgent];
    return @{@"Bundled":bundled,@"Available":@(agentOutdated||driverOutdated),@"Signature":sig};
}
- (BOOL)guestToolsUpdateAvailable {
    if(!self.machine.windowsGuest)return NO;
    return [[VIMSession guestToolsStatusForMachine:self.machine][@"UpdateAvailable"] boolValue];
}
+ (NSDictionary<NSString *, id> *)guestToolsStatusForMachine:(VIMMachine *)machine {
    VIMSession *session=machine?sessions[SessionKey(machine)]:nil;
    BOOL running=(session!=nil&&session.task.running);
    BOOL connected=(running&&session.windowsAgent.isConnected);
    NSDictionary *bundled=[self bundledGuestToolsVersionInfo];
    NSString *bundledDriver=[bundled[@"driver_version"] isKindOfClass:NSString.class]?bundled[@"driver_version"]:@"";
    NSString *bundledAgent=[bundled[@"agent_version"] isKindOfClass:NSString.class]?bundled[@"agent_version"]:@"";
    NSString *bundledRootCert=[bundled[@"root_cert_bundle_version"] isKindOfClass:NSString.class]?bundled[@"root_cert_bundle_version"]:@"";
    NSDictionary *persisted=machine?[self readPersistedGuestToolsStatusForMachine:machine]:nil;
    NSString *persistedDriver=[persisted[@"DriverVersion"] isKindOfClass:NSString.class]?persisted[@"DriverVersion"]:@"";
    NSString *persistedAgent=[persisted[@"AgentVersion"] isKindOfClass:NSString.class]?persisted[@"AgentVersion"]:@"";
    NSString *persistedOS=[persisted[@"GuestOSVersion"] isKindOfClass:NSString.class]?persisted[@"GuestOSVersion"]:@"";
    NSString *persistedRootCert=[persisted[@"RootCertBundleVersion"] isKindOfClass:NSString.class]?persisted[@"RootCertBundleVersion"]:@"";

    NSString *driverVer=connected?(session.windowsAgent.driverVersion?:@""):persistedDriver;
    NSString *agentVer=connected?(session.windowsAgent.agentVersion?:@""):persistedAgent;
    NSString *guestOSVer=@"";
    if(connected&&session.windowsAgent.guestOSVersion.length)guestOSVer=session.windowsAgent.guestOSVersion;
    else if(persistedOS.length)guestOSVer=persistedOS;
    else guestOSVer=VIMWindowsDefaultOSVersionStringForConfiguration(machine.guest,machine.configuration);

    BOOL installed=connected||[persisted[@"InstalledOnce"] boolValue]||driverVer.length>0||agentVer.length>0;
    BOOL agentOutdated=bundledAgent.length&&agentVer.length&&
        ([VIMUpdateChecker compareVersion:bundledAgent toVersion:agentVer]==NSOrderedDescending);
    BOOL driverMissing=connected&&bundledDriver.length&&!driverVer.length&&
        (!session.launchedWindowsGPU.length||[session.launchedWindowsGPU isEqual:@"virtio-gpu"]);
    BOOL driverOutdated=driverMissing||(bundledDriver.length&&driverVer.length&&
        ([VIMUpdateChecker compareVersion:bundledDriver toVersion:driverVer]==NSOrderedDescending));
    BOOL updateAvailable=installed&&(agentOutdated||driverOutdated);

    BOOL tls12Enabled=connected?(session.windowsAgent.guestTLS12RegistryEnabled||session.windowsAgent.guestTLS12Enabled):
        [persisted[@"TLS12Enabled"] boolValue];
    BOOL tlsRebootRequired=connected?session.windowsAgent.guestTLSRebootRequired:NO;
    BOOL kb3140245Present=connected?session.windowsAgent.guestKB3140245Present:[persisted[@"KB3140245Present"] boolValue];
    BOOL kb4019276Present=connected?session.windowsAgent.guestKB4019276Present:[persisted[@"KB4019276Present"] boolValue];
    NSString *rootCertVer=connected?(session.windowsAgent.guestRootCertBundleVersion?:@""):persistedRootCert;
    BOOL rootCertsOutdated=(bundledRootCert.length>0&&installed&&![bundledRootCert isEqualToString:rootCertVer]);
    BOOL installerRunning=connected?session.windowsAgent.guestInstallerRunning:NO;

    return @{
        @"Running":@(running),
        @"Connected":@(connected),
        @"Installed":@(installed),
        @"UpdateAvailable":@(updateAvailable),
        @"DriverVersion":driverVer?:@"",
        @"AgentVersion":agentVer?:@"",
        @"BundledDriverVersion":bundledDriver?:@"",
        @"BundledAgentVersion":bundledAgent?:@"",
        @"BundledRootCertVersion":bundledRootCert?:@"",
        @"GuestOSVersion":guestOSVer?:@"",
        @"TLS12Enabled":@(tls12Enabled),
        @"TLSRebootRequired":@(tlsRebootRequired),
        @"KB3140245Present":@(kb3140245Present),
        @"KB4019276Present":@(kb4019276Present),
        @"RootCertBundleVersion":rootCertVer?:@"",
        @"RootCertsOutdated":@(rootCertsOutdated),
        @"InstallerRunning":@(installerRunning),
    };
}
+ (void)applyModernHTTPSForMachine:(VIMMachine *)machine window:(NSWindow *)window completion:(void (^_Nullable)(BOOL ok, NSString *_Nullable message))completion {
    NSAssert(NSThread.isMainThread,@"Session UI is main-thread owned");
    if(!machine||!machine.windowsGuest){if(completion)completion(NO,nil);return;}
    VIMSession *session=sessions[SessionKey(machine)];
    NSWindow *presentWindow=window?:session.window?:NSApp.mainWindow;
    if(!session||!session.task.running) {
        NSString *msg=VIMLocalized(@"session.tls.start-vm-detail", @"Start this Windows virtual machine before applying Modern HTTPS (TLS 1.2 and Root CA) settings.");
        NSAlert *alert=[NSAlert new];
        alert.messageText=VIMLocalized(@"session.tls.start-vm-title", @"Start Virtual Machine First");
        alert.informativeText=msg;
        [alert addButtonWithTitle:VIMLocalized(@"common.ok", @"OK")];
        VIMPresentAlert(alert,presentWindow,nil);
        if(completion)completion(NO,msg);
        return;
    }
    [session applyWindowsModernHTTPSInteractive:YES window:presentWindow completion:completion];
}
+ (void)restartGuestForMachine:(VIMMachine *)machine {
    NSAssert(NSThread.isMainThread,@"Session UI is main-thread owned");
    if(!machine)return;
    VIMSession *session=sessions[SessionKey(machine)];
    if(!session||!session.task.running)return;
    [session restartWindowsGuestInteractive:YES];
}
+ (void)installGuestToolsForMachine:(VIMMachine *)machine window:(NSWindow *)window {
    NSAssert(NSThread.isMainThread,@"Session UI is main-thread owned");
    if(!machine||!machine.windowsGuest)return;
    VIMSession *session=sessions[SessionKey(machine)];
    NSWindow *presentWindow=window?:session.window?:NSApp.mainWindow;
    if(session&&session.task.running) {
        [session presentInstallGuestToolsInWindow:presentWindow];
        return;
    }
    NSString *isoPath=[self guestToolsISOPath];
    if(!isoPath.length) {
        VIMPresentError(VIMSessionError(VIMLocalized(@"session.guest-tools-iso-missing", @"Guest Tools disc image is missing from this app.")),presentWindow);
        return;
    }
    for(NSDictionary *img in [self connectedImagesForMachine:machine]) {
        if([img[@"Path"] isEqualToString:isoPath]) {
            NSAlert *alert=[NSAlert new];
            alert.messageText=VIMLocalized(@"session.guest-tools-cd-inserted", @"Guest Tools CD Inserted");
            alert.informativeText=VIMLocalized(@"session.guest-tools-cd-inserted-info", @"Open the ChimeraVM Tools drive in Windows Explorer and run Setup.exe to install graphics drivers and integration tools.");
            [alert addButtonWithTitle:VIMLocalized(@"common.ok", @"OK")];
            VIMPresentAlert(alert,presentWindow,nil);
            return;
        }
    }
    NSUInteger targetSlot=NSNotFound;
    for(NSUInteger slot=0;slot<VIMImageSlotCount;slot++) {
        if(![self imageRecordForMachine:machine slot:slot]){targetSlot=slot;break;}
    }
    if(targetSlot==NSNotFound) {
        VIMPresentError(VIMSessionError(VIMLocalized(@"session.all-cd-slots-in-use", @"All four CD/DVD image slots are in use. Disconnect an image first.")),presentWindow);
        return;
    }
    [self insertImage:isoPath slot:targetSlot machine:machine completion:^(NSError *error){
        if(error){VIMPresentError(error,presentWindow);return;}
        NSAlert *alert=[NSAlert new];
        alert.messageText=VIMLocalized(@"session.guest-tools-cd-inserted", @"Guest Tools CD Inserted");
        alert.informativeText=VIMLocalized(@"session.guest-tools-cd-inserted-info", @"Open the ChimeraVM Tools drive in Windows Explorer and run Setup.exe to install graphics drivers and integration tools.");
        [alert addButtonWithTitle:VIMLocalized(@"common.ok", @"OK")];
        VIMPresentAlert(alert,presentWindow,nil);
    }];
}
- (void)autoEjectBundledGuestToolsISOIfMounted {
    if(!self.machine.windowsGuest||!self.task.running||self.mediaChangePending)return;
    if(self.windowsAgent.guestInstallerRunning||self.guestToolsISOMountedThisBoot)return;
    for(NSDictionary *img in [VIMSession connectedImagesForMachine:self.machine]) {
        NSString *imgPath=img[@"Path"];
        if([VIMSession isGuestToolsISOPath:imgPath]) {
            NSUInteger slot=[img[@"Slot"] unsignedIntegerValue];
            __weak VIMSession *weakSelf=self;
            [VIMSession insertImage:@"" slot:slot machine:self.machine completion:^(NSError *err){
                VIMSession *s=weakSelf;
                if(!s)return;
                if(!err) {
                    [s.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] Auto-ejected up-to-date Guest Tools ISO from slot %lu\n",(unsigned long)slot] dataUsingEncoding:NSUTF8StringEncoding]];
                } else {
                    [s.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] Auto-eject Guest Tools ISO skipped: %@\n",err.localizedDescription] dataUsingEncoding:NSUTF8StringEncoding]];
                }
            }];
            break;
        }
    }
}
- (void)checkWindowsGuestToolsVersion {
    if(self.windowsToolsUpdateChecked||self.windowsAgent.guestInstallerRunning)return;
    self.windowsToolsUpdateChecked=YES;
    NSString *agentVer=self.windowsAgent.agentVersion?:@"";
    NSString *driverVer=self.windowsAgent.driverVersion?:@"";
    self.windowsToolsCheckedVersion=(agentVer.length||driverVer.length)?[NSString stringWithFormat:@"%@|%@",driverVer,agentVer]:nil;
    [self persistWindowsGuestToolsStatus];
    NSDictionary *state=[self guestToolsUpdateState];
    if(![state[@"Available"] boolValue]) {
        [self dismissWindowsBannerWithID:@"guest-tools-update" invokeDismissBlock:NO];
        [self autoEjectBundledGuestToolsISOIfMounted];
        return;
    }
    if(self.guestToolsISOMountedThisBoot)return;
    NSString *sig=state[@"Signature"]?:@"";
    if(self.diagnosticDirectory.length||!sig.length)return;
    if([self.windowsToolsUpdateAlertedSignature isEqualToString:sig])return;
    NSString *dismissed=[self.machine.editableConfiguration[@"DismissedGuestToolsVersion"] isKindOfClass:NSString.class]?self.machine.editableConfiguration[@"DismissedGuestToolsVersion"]:nil;
    if([dismissed isEqualToString:sig])return;
    self.windowsToolsUpdateAlertedSignature=sig;
    NSDictionary *bundled=state[@"Bundled"];
    NSString *bundledDriver=[bundled[@"driver_version"] isKindOfClass:NSString.class]?bundled[@"driver_version"]:@"";
    NSString *bundledAgent=[bundled[@"agent_version"] isKindOfClass:NSString.class]?bundled[@"agent_version"]:@"";
    __weak VIMSession *weakSelf=self;
    [self showWindowsBannerWithID:@"guest-tools-update"
                         priority:50
                             icon:@"arrow.down.circle"
                            title:VIMLocalized(@"session.guest-tools-banner.update-title", @"Guest Tools Update Available")
                           detail:[NSString stringWithFormat:
                               VIMLocalized(@"session.guest-tools-banner.update-detail", @"Guest Tools %@ (driver %@) is ready to install."),
                               bundledAgent.length?bundledAgent:@"-",bundledDriver.length?bundledDriver:@"-"]
                     primaryTitle:VIMLocalized(@"session.guest-tools-banner.update-action", @"Update Guest Tools…")
                    primaryAction:^{
                        VIMSession *live=weakSelf;
                        if(live)[live installGuestTools:live];
                    }
                   secondaryTitle:nil
                  secondaryAction:nil
                    dismissAction:^{
                        VIMSession *live=weakSelf;
                        if(!live)return;
                        if([live.machine respondsToSelector:@selector(saveSettings:error:)])
                            [live.machine saveSettings:@{@"DismissedGuestToolsVersion":sig} error:nil];
                    }];
}
- (NSArray<NSDictionary<NSString *, id> *> *)qmpVirtioFSSharesPayloadFromConfigFolders:(NSArray *)folders {
    NSMutableArray<NSDictionary<NSString *, id> *> *out=[NSMutableArray array];
    NSMutableSet<NSString *> *seenNames=[NSMutableSet set];
    for(id item in folders) {
        if(![item isKindOfClass:NSDictionary.class])continue;
        NSString *name=[item[@"Name"] isKindOfClass:NSString.class]?item[@"Name"]:@"";
        NSString *folderPath=[item[@"Path"] isKindOfClass:NSString.class]?item[@"Path"]:@"";
        if(!name.length||!folderPath.isAbsolutePath)continue;
        NSString *lower=name.lowercaseString;
        if([seenNames containsObject:lower])continue;
        BOOL isDir=NO;
        if(![NSFileManager.defaultManager fileExistsAtPath:folderPath isDirectory:&isDir]||!isDir)continue;
        [seenNames addObject:lower];
        [out addObject:@{@"name":name,@"path":folderPath,@"readonly":@([item[@"ReadOnly"] boolValue])}];
    }
    return out;
}
- (BOOL)writeVirtioFSSharesJSONForFolders:(NSArray *)folders error:(NSError **)error {
    if(!self.runtimeDirectory.length)return NO;
    NSArray *shares=[self qmpVirtioFSSharesPayloadFromConfigFolders:folders?:@[]];
    NSData *json=[NSJSONSerialization dataWithJSONObject:@{@"shares":shares} options:0 error:error];
    if(!json)return NO;
    NSString *path=[self.runtimeDirectory stringByAppendingPathComponent:@"virtiofs-shares.json"];
    return [json writeToFile:path options:NSDataWritingAtomic error:error];
}
- (NSString *)effectiveVirtioFSState {
    if(!self.virtioFsDeviceAttached)return @"disabled";
    if(!self.task.running)return @"disabled";
    if(!self.windowsAgent.isConnected)return @"starting";
    NSString *reported=self.windowsAgent.virtioFsState;
    if([@[@"active",@"idle",@"starting",@"unavailable",@"disabled"] containsObject:reported?:@""]) {
        return reported;
    }
    // Older Guest Tools / vag-agent predating VirtIO-FS reports no virtioFsState:
    // treat as unavailable so WebDAV fallback works seamlessly without regression.
    return @"unavailable";
}
- (NSString *)effectiveVirtioFSReason {
    if(!self.virtioFsDeviceAttached)return @"disabled";
    if(!self.windowsAgent.isConnected)return @"agent-not-connected";
    if(self.windowsAgent.virtioFsReason.length)return self.windowsAgent.virtioFsReason;
    if(!self.windowsAgent.virtioFsState.length)return @"guest-tools-outdated";
    return @"";
}
- (NSString *)effectiveSharedFolderTransport {
    NSString *state=[self effectiveVirtioFSState];
    NSString *backend=VIMWindowsSharedFolderBackend(self.machine.guest,self.machine.editableConfiguration);
    if([state isEqual:@"active"]||[state isEqual:@"idle"]) {
        return @"virtiofs";
    }
    if([state isEqual:@"starting"]) {
        if(self.virtioFsFallbackActive&&![backend isEqual:@"virtiofs"])return @"webdav";
        return @"virtiofs";
    }
    if([backend isEqual:@"virtiofs"])return @"none";
    return @"webdav";
}
- (void)setPendingGuestToolsVirtioFsInstallFlag:(BOOL)pending {
    if(!self.machine.URL)return;
    NSMutableDictionary *persisted=[(self.readPersistedGuestToolsStatus?:@{}) mutableCopy];
    if(pending)persisted[@"PendingGuestToolsVirtioFsInstall"]=@YES;
    else [persisted removeObjectForKey:@"PendingGuestToolsVirtioFsInstall"];
    persisted[@"UpdatedAt"]=NSDate.date;
    NSData *plist=[NSPropertyListSerialization dataWithPropertyList:persisted format:NSPropertyListXMLFormat_v1_0 options:0 error:NULL];
    if(plist)[plist writeToURL:[self.machine.URL URLByAppendingPathComponent:@"State/GuestToolsStatus.plist"] options:NSDataWritingAtomic error:NULL];
    self.lastPersistedGuestToolsSnapshot=nil;
}
- (void)ejectEphemeralUpdatesISOWithCompletion:(void (^_Nullable)(void))completion {
    NSUInteger slot=self.ephemeralUpdatesSlot;
    NSString *isoPath=self.ephemeralUpdatesISOPath;
    self.ephemeralUpdatesSlot=NSNotFound;
    self.ephemeralUpdatesISOPath=nil;
    void (^cleanupFile)(void)=^{
        if(isoPath.length)[NSFileManager.defaultManager removeItemAtPath:isoPath error:nil];
        if(completion)completion();
    };
    if(slot!=NSNotFound&&self.task.running) {
        [self changeRemovableMedia:@"" format:nil slot:slot completion:^(NSError *ignored){
            (void)ignored;
            cleanupFile();
        }];
    } else {
        cleanupFile();
    }
}
- (void)presentPathBWindows7UpdatesDownloadFailure:(nullable NSError *)err
                                           entries:(NSArray<VIMWindowsUpdateEntry *> *)entries {
    if(!self.window||!self.task.running)return;
    NSString *reason=[VIMWindowsUpdateCatalog userFriendlyReasonForError:err];
    NSUInteger savedCount=[err.userInfo[VIMWindowsUpdateCompletedCountKey] unsignedIntegerValue];
    NSUInteger totalCount=[err.userInfo[VIMWindowsUpdateTotalCountKey] unsignedIntegerValue]?:entries.count;
    NSString *resumeNote=savedCount>0
        ?[NSString stringWithFormat:VIMLocalized(@"session.win7-updates.failed-saved-partial", @"%lu of %lu updates were saved, so retrying will resume where it left off."), (unsigned long)savedCount, (unsigned long)totalCount]
        :VIMLocalized(@"session.win7-updates.failed-saved-generic", @"Completed files are saved automatically, so retrying picks up where it left off.");
    NSAlert *alert=[NSAlert new];
    alert.messageText=VIMLocalized(@"session.win7-updates.failed-title", @"Couldn’t Download Windows 7 Updates");
    alert.informativeText=[NSString stringWithFormat:VIMLocalized(@"session.win7-updates.failed-detail", @"%@ %@\n\nShared folders remain available in compatibility mode, and you can install updates anytime later."),reason,resumeNote];
    [alert addButtonWithTitle:VIMLocalized(@"session.win7-updates.retry", @"Retry")];
    [alert addButtonWithTitle:VIMLocalized(@"session.win7-updates.import-local", @"Import Local Files…")];
    [alert addButtonWithTitle:VIMLocalized(@"session.win7-updates.keep-compat", @"Keep Compatibility Mode")];
    __weak VIMSession *weakSelf=self;
    VIMPresentAlert(alert,self.window,^(NSModalResponse resp){
        VIMSession *s=weakSelf;
        if(!s||!s.task.running)return;
        if(resp==NSAlertFirstButtonReturn) {
            [s startPathBWindows7UpdatesRepair];
        } else if(resp==NSAlertSecondButtonReturn) {
            NSOpenPanel *panel=[NSOpenPanel openPanel];
            panel.canChooseDirectories=YES;
            panel.canChooseFiles=NO;
            panel.allowsMultipleSelection=NO;
            panel.prompt=VIMLocalized(@"creation.windows-updates-import-prompt", @"Import");
            panel.message=VIMLocalized(@"creation.updates.win7-import", @"Choose a folder containing Windows 7 SP1 update (.msu) files.");
            [panel beginSheetModalForWindow:s.window completionHandler:^(NSModalResponse pResp){
                VIMSession *ps=weakSelf;
                if(!ps||!ps.task.running)return;
                if(pResp!=NSModalResponseOK||!panel.URL) {
                    [ps evaluateVirtioFSStateAndBanners];
                    return;
                }
                NSURL *pickedURL=panel.URL;
                dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
                    NSError *impErr=nil;
                    NSUInteger imported=[VIMWindowsUpdateCatalog importUpdatesFromDirectory:pickedURL entries:entries cacheDirectory:nil error:&impErr];
                    dispatch_async(dispatch_get_main_queue(),^{
                        VIMSession *live=weakSelf;
                        if(!live||!live.task.running)return;
                        if(imported>0) {
                            [live startPathBWindows7UpdatesRepair];
                        } else {
                            NSAlert *noMatch=[NSAlert new];
                            noMatch.messageText=VIMLocalized(@"creation.windows-updates-import-none-title", @"No Matching Updates Found");
                            noMatch.informativeText=impErr?[VIMWindowsUpdateCatalog userFriendlyReasonForError:impErr]:VIMLocalized(@"creation.windows-updates-import-none-detail", @"No verified Windows 7 SP1 update (.msu) files were found in the selected folder.");
                            [noMatch addButtonWithTitle:VIMLocalized(@"common.ok", @"OK")];
                            VIMPresentAlert(noMatch,live.window,^(NSModalResponse ignored){
                                (void)ignored;
                                [live evaluateVirtioFSStateAndBanners];
                            });
                        }
                    });
                });
            }];
        } else {
            s.windowsKB4474419BannerDismissed=YES;
        }
    });
}
- (void)startPathBWindows7UpdatesRepair {
    if(!self.machine.windowsGuest||!self.task.running||self.windowsUpdatesInstallInFlight)return;
    NSString *arch=VIMWindowsCanonicalArch(self.machine.guest,self.machine.configuration);
    NSError *catErr=nil;
    NSArray<VIMWindowsUpdateEntry *> *entries=[VIMWindowsUpdateCatalog entriesForGuest:@"win7" arch:arch build:7601 catalogURL:nil error:&catErr];
    if(!entries.count) {
        VIMPresentError(catErr?:VIMSessionError(VIMLocalized(@"session.win7-updates.catalog-missing", @"Windows 7 SP1 update catalog entries were not found.")),self.window);
        return;
    }
    self.windowsUpdatesInstallInFlight=YES;
    [self dismissWindowsBannerWithID:@"virtiofs-kb4474419-repair" invokeDismissBlock:NO];
    [self.log writeData:[@"\n[ChimeraVM] Starting Windows 7 SP1 required updates download (KB4490628/KB4474419/KB3140245)…\n" dataUsingEncoding:NSUTF8StringEncoding]];
    __weak VIMSession *weakSelf=self;
    __block NSTimeInterval lastBannerUpdate=0;
    __block BOOL lastRetrying=NO;
    void (^showProgressBanner)(NSString *, BOOL) = ^(NSString *detailText, BOOL allowCancel) {
        VIMSession *ps=weakSelf;
        if(!ps||!ps.task.running)return;
        [ps showWindowsBannerWithID:@"virtiofs-kb4474419-progress"
                           priority:56
                               icon:@"arrow.down.circle"
                              title:VIMLocalized(@"session.win7-updates.progress-title", @"Installing Windows 7 Updates")
                             detail:detailText
                       primaryTitle:allowCancel?VIMLocalized(@"common.cancel", @"Cancel"):nil
                      primaryAction:allowCancel?^{
                          VIMSession *live=weakSelf;
                          if(live)[live.windowsUpdatesDownloadHandle cancel];
                      }:nil
                     secondaryTitle:nil
                    secondaryAction:nil
                      dismissAction:nil];
    };
    showProgressBanner(VIMLocalized(@"session.win7-updates.preparing", @"Preparing Windows 7 updates…"), YES);

    self.windowsUpdatesDownloadHandle=[VIMWindowsUpdateCatalog ensureEntriesCached:entries cacheDirectory:nil statusProgress:^(VIMWindowsUpdateProgress *st){
        VIMSession *s=weakSelf;
        if(!s||!s.task.running)return;
        NSTimeInterval now=NSProcessInfo.processInfo.systemUptime;
        if(st.retrying!=lastRetrying||(now-lastBannerUpdate)>=0.20||st.completedBytes>=st.totalBytes) {
            lastBannerUpdate=now;
            lastRetrying=st.retrying;
            showProgressBanner(st.statusMessage, YES);
        }
    } completion:^(BOOL ok,NSArray<NSDictionary<NSString *,id> *> *staged,NSError *err){
        VIMSession *s=weakSelf;
        if(!s)return;
        s.windowsUpdatesDownloadHandle=nil;
        if(!ok||!staged.count||!s.task.running) {
            [s dismissWindowsBannerWithID:@"virtiofs-kb4474419-progress" invokeDismissBlock:NO];
            s.windowsUpdatesInstallInFlight=NO;
            if(!s.task.running)return;
            if(err&&[err.domain isEqualToString:NSCocoaErrorDomain]&&err.code==NSUserCancelledError) {
                [s evaluateVirtioFSStateAndBanners];
                return;
            }
            [s presentPathBWindows7UpdatesDownloadFailure:err entries:entries];
            return;
        }
        showProgressBanner(VIMLocalized(@"session.win7-updates.installing-in-windows", @"Installing updates inside Windows…"), NO);
        NSString *isoPath=[s.runtimeDirectory stringByAppendingPathComponent:@"VAGWindowsUpdates.iso"];
        NSArray<NSDictionary<NSString *,id> *> *stagedCopy=[staged copy];
        NSString *archCopy=[arch copy];
        // Assemble VAGWindowsUpdates.iso (copy + SHA-256 + hdiutil makehybrid) off the main thread.
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
            NSError *isoErr=nil;
            BOOL built=[VIMWindowsUpdateCatalog createTransientUpdatesISOForStagedUpdates:stagedCopy guest:@"win7" arch:archCopy build:7601 outputURL:[NSURL fileURLWithPath:isoPath] error:&isoErr];
            dispatch_async(dispatch_get_main_queue(),^{
                VIMSession *isoS=weakSelf;
                if(!isoS){[NSFileManager.defaultManager removeItemAtPath:isoPath error:nil];return;}
                if(!built||!isoS.task.running) {
                    [NSFileManager.defaultManager removeItemAtPath:isoPath error:nil];
                    [isoS dismissWindowsBannerWithID:@"virtiofs-kb4474419-progress" invokeDismissBlock:NO];
                    isoS.windowsUpdatesInstallInFlight=NO;
                    if(!built)VIMPresentError(isoErr?:VIMSessionError(@"Couldn’t prepare the Windows 7 updates disc image."),isoS.window);
                    [isoS evaluateVirtioFSStateAndBanners];
                    return;
                }
                NSUInteger freeSlot=NSNotFound;
                for(NSUInteger slot=0;slot<VIMImageSlotCount;slot++) {
                    if(![VIMSession imageRecordForMachine:isoS.machine slot:slot]){freeSlot=slot;break;}
                }
                if(freeSlot==NSNotFound) {
                    [NSFileManager.defaultManager removeItemAtPath:isoPath error:nil];
                    [isoS dismissWindowsBannerWithID:@"virtiofs-kb4474419-progress" invokeDismissBlock:NO];
                    isoS.windowsUpdatesInstallInFlight=NO;
                    VIMPresentError(VIMSessionError(VIMLocalized(@"session.all-cd-slots-in-use", @"All four CD/DVD image slots are in use. Disconnect an image first.")),isoS.window);
                    [isoS evaluateVirtioFSStateAndBanners];
                    return;
                }
                // Ephemeral hot-mount: bypasses Machine.plist persistence completely.
                [isoS changeRemovableMedia:isoPath format:@"raw" slot:freeSlot completion:^(NSError *mountErr){
                    VIMSession *live=weakSelf;
                    if(!live)return;
                    if(mountErr) {
                        [NSFileManager.defaultManager removeItemAtPath:isoPath error:nil];
                        [live dismissWindowsBannerWithID:@"virtiofs-kb4474419-progress" invokeDismissBlock:NO];
                        live.windowsUpdatesInstallInFlight=NO;
                        VIMPresentError(mountErr,live.window);
                        [live evaluateVirtioFSStateAndBanners];
                        return;
                    }
                    live.ephemeralUpdatesSlot=freeSlot;
                    live.ephemeralUpdatesISOPath=isoPath;
                    [live.windowsAgent requestInstallUpdatesWithCompletion:^(BOOL instOK,BOOL rebootReq,NSString *instErr){
                        VIMSession *doneS=weakSelf;
                        if(!doneS)return;
                        [doneS ejectEphemeralUpdatesISOWithCompletion:^{
                            [doneS dismissWindowsBannerWithID:@"virtiofs-kb4474419-progress" invokeDismissBlock:NO];
                            doneS.windowsUpdatesInstallInFlight=NO;
                            if(!instOK) {
                                VIMPresentError(VIMSessionError(instErr?:@"Windows update installation didn’t finish. You can try again later."),doneS.window);
                                [doneS evaluateVirtioFSStateAndBanners];
                                return;
                            }
                            [doneS setPendingGuestToolsVirtioFsInstallFlag:YES];
                            if(rebootReq&&doneS.task.running&&doneS.windowsAgent.isConnected) {
                                NSAlert *alert=[NSAlert new];
                                alert.messageText=VIMLocalized(@"session.win7-updates.reboot-title", @"Updates installed — restart Windows to enable fast shared folders");
                                alert.informativeText=VIMLocalized(@"session.win7-updates.reboot-detail", @"ChimeraVM will finish setting up fast shared folders automatically after Windows restarts.");
                                [alert addButtonWithTitle:VIMLocalized(@"session.restart-now", @"Restart Now")];
                                [alert addButtonWithTitle:VIMLocalized(@"common.later", @"Later")];
                                VIMPresentAlert(alert,doneS.window,^(NSModalResponse resp){
                                    if(resp==NSAlertFirstButtonReturn&&doneS.task.running&&doneS.windowsAgent.isConnected) {
                                        [doneS.windowsAgent requestRestartWithCompletion:nil];
                                    }
                                });
                            } else if(doneS.task.running&&doneS.windowsAgent.isConnected) {
                                [doneS evaluateVirtioFSStateAndBanners];
                            }
                        }];
                    }];
                }];
            });
        });
    }];
}
- (void)evaluateVirtioFSStateAndBanners {
    if(!self.machine.windowsGuest||!self.task.running)return;
    NSDictionary *config=self.machine.editableConfiguration;
    NSArray *folders=VIMActiveWindowsShares(config);
    NSString *state=[self effectiveVirtioFSState];
    NSString *reason=[self effectiveVirtioFSReason];
    NSString *backend=VIMWindowsSharedFolderBackend(self.machine.guest,config);

    if([state isEqual:@"active"]||[state isEqual:@"idle"]) {
        // Healthy VirtIO-FS state ("idle" with 0 shares NEVER falls back to WebDAV).
        BOOL wasFallback=self.virtioFsFallbackActive;
        [self.virtioFsFallbackTimer invalidate];
        self.virtioFsFallbackTimer=nil;
        self.virtioFsFallbackActive=NO;
        self.sharedFolderServer.folders=@[];
        if(wasFallback) {
            // Force a VirtIO-FS re-sync so vag-agent clears the stale WebDAV Z: fallback.
            self.windowsSharesSyncPending=YES;
        }
        [self dismissWindowsBannerWithID:@"virtiofs-kb4474419-repair" invokeDismissBlock:NO];
        NSDictionary *persisted=[self readPersistedGuestToolsStatus];
        if([persisted[@"PendingGuestToolsVirtioFsInstall"] boolValue]) {
            [self setPendingGuestToolsVirtioFsInstallFlag:NO];
        }
        return;
    }

    if([state isEqual:@"starting"]) {
        if(!self.virtioFsFallbackActive) {
            self.sharedFolderServer.folders=@[];
        }
        NSUInteger validShareCount=[self qmpVirtioFSSharesPayloadFromConfigFolders:folders].count;
        // Start 12s fallback timer ONLY when valid shares > 0 and backend is "auto".
        if(validShareCount>0&&[backend isEqual:@"auto"]&&!self.virtioFsFallbackActive&&!self.virtioFsFallbackTimer) {
            __weak VIMSession *weakSelf=self;
            self.virtioFsFallbackTimer=[NSTimer scheduledTimerWithTimeInterval:12.0 repeats:NO block:^(NSTimer *timer){
                (void)timer;
                VIMSession *s=weakSelf;
                if(!s)return;
                s.virtioFsFallbackTimer=nil;
                if(!s.task.running||!s.windowsAgent.isConnected)return;
                NSString *cur=[s effectiveVirtioFSState];
                NSArray *curFolders=VIMActiveWindowsShares(s.machine.editableConfiguration);
                if([cur isEqual:@"starting"]&&[s qmpVirtioFSSharesPayloadFromConfigFolders:curFolders].count>0&&
                   [VIMWindowsSharedFolderBackend(s.machine.guest,s.machine.editableConfiguration) isEqual:@"auto"]) {
                    s.virtioFsFallbackActive=YES;
                    s.sharedFolderServer.folders=curFolders;
                    [s syncWindowsSharedFoldersWithCompletion:nil];
                }
            }];
        } else if(validShareCount==0&&self.virtioFsFallbackTimer) {
            [self.virtioFsFallbackTimer invalidate];
            self.virtioFsFallbackTimer=nil;
        }
        return;
    }

    // "unavailable" or "disabled"
    [self.virtioFsFallbackTimer invalidate];
    self.virtioFsFallbackTimer=nil;
    self.sharedFolderServer.folders=[backend isEqual:@"virtiofs"]?@[] : folders;

    // Path B post-reboot loop: KB4474419 is now present -> auto-install WinFsp/viofs via Guest Tools ISO.
    NSDictionary *persisted=[self readPersistedGuestToolsStatus];
    if([persisted[@"PendingGuestToolsVirtioFsInstall"] boolValue]&&
       self.windowsAgent.guestKB4474419Present&&
       [state isEqual:@"unavailable"]&&
       ([reason isEqual:@"winfsp-not-installed"]||[reason isEqual:@"service-not-installed"]||
        [reason isEqual:@"viofs-driver-missing"]||[reason isEqual:@"guest-tools-outdated"])&&
       !self.windowsAgent.guestInstallerRunning&&
       !self.pendingGuestToolsVirtioFsAutoMountTriggered) {
        self.pendingGuestToolsVirtioFsAutoMountTriggered=YES;
        [self setPendingGuestToolsVirtioFsInstallFlag:NO];
        [self presentInstallGuestToolsInWindow:self.window];
        return;
    }

    // Path B repair banner when Win7 SP1 lacks KB4474419 (SHA-2).
    if(self.virtioFsDeviceAttached&&[state isEqual:@"unavailable"]&&[reason isEqual:@"missing-kb4474419"]&&
       !self.windowsKB4474419BannerDismissed&&!self.windowsUpdatesInstallInFlight&&!self.diagnosticDirectory.length) {
        __weak VIMSession *weakSelf=self;
        [self showWindowsBannerWithID:@"virtiofs-kb4474419-repair"
                             priority:55
                                 icon:@"arrow.down.circle"
                                title:VIMLocalized(@"session.win7-updates.banner-title", @"Install Windows 7 updates to enable fast shared folders")
                               detail:VIMLocalized(@"session.win7-updates.banner-detail-clean", @"Download and install official Microsoft updates to enable fast shared folders. Compatibility mode remains available meanwhile.")
                         primaryTitle:VIMLocalized(@"session.win7-updates.banner-install", @"Install Updates…")
                        primaryAction:^{
                            VIMSession *live=weakSelf;
                            if(live)[live startPathBWindows7UpdatesRepair];
                        }
                       secondaryTitle:VIMLocalized(@"common.later", @"Later")
                      secondaryAction:^{
                          VIMSession *live=weakSelf;
                          if(live)live.windowsKB4474419BannerDismissed=YES;
                      }
                        dismissAction:^{
                            VIMSession *live=weakSelf;
                            if(live)live.windowsKB4474419BannerDismissed=YES;
                        }];
    }
}
- (NSArray<void (^)(BOOL, NSString *_Nullable)> *)takePendingSharesSyncCompletions {
    NSArray<void (^)(BOOL, NSString *_Nullable)> *cbs=[self.pendingSharesSyncCompletions copy]?:@[];
    self.pendingSharesSyncCompletions=nil;
    return cbs;
}
- (void)finishPendingSharesSyncCompletionsWithOK:(BOOL)ok error:(nullable NSString *)err {
    NSArray<void (^)(BOOL, NSString *_Nullable)> *cbs=[self takePendingSharesSyncCompletions];
    for(void (^cb)(BOOL, NSString *_Nullable) in cbs)cb(ok,err);
}
- (void)completeCurrentSharesSyncWithOK:(BOOL)ok
                                  error:(nullable NSString *)err
                             completion:(void (^_Nullable)(BOOL, NSString *_Nullable))completion {
    self.windowsSharesSyncInFlight=NO;
    if(completion)completion(ok,err);
    // Snapshot queued waiters BEFORE starting any follow-up sync so waiters that
    // arrive during the follow-up are never prematurely resolved by this batch.
    NSArray<void (^)(BOOL, NSString *_Nullable)> *queued=[self takePendingSharesSyncCompletions];
    if(self.windowsSharesSyncPending&&self.task.running) {
        self.windowsSharesSyncPending=NO;
        [self syncWindowsSharedFoldersWithCompletion:^(BOOL ok2,NSString *err2){
            for(void (^cb)(BOOL, NSString *_Nullable) in queued)cb(ok2,err2);
        }];
    } else {
        if(!self.task.running)self.windowsSharesSyncPending=NO;
        BOOL qOK=self.task.running?ok:NO;
        NSString *qErr=self.task.running?err:@"VM not running";
        for(void (^cb)(BOOL, NSString *_Nullable) in queued)cb(qOK,qErr);
    }
}
- (void)syncWindowsSharedFoldersWithCompletion:(void (^_Nullable)(BOOL ok,NSString *_Nullable err))completion {
    if(!self.machine.windowsGuest||!self.task.running) {
        self.windowsSharesSyncInFlight=NO;
        self.windowsSharesSyncPending=NO;
        [self finishPendingSharesSyncCompletionsWithOK:NO error:@"VM not running"];
        if(completion)completion(NO,@"VM not running");
        return;
    }
    if(self.windowsSharesSyncInFlight) {
        self.windowsSharesSyncPending=YES;
        if(completion) {
            if(!self.pendingSharesSyncCompletions)self.pendingSharesSyncCompletions=[NSMutableArray array];
            [self.pendingSharesSyncCompletions addObject:[completion copy]];
        }
        return;
    }
    NSDictionary *config=self.machine.editableConfiguration;
    NSArray *folders=VIMActiveWindowsShares(config);
    __weak VIMSession *weakSelf=self;

    void (^syncWebDAV)(void)=^{
        VIMSession *s=weakSelf;
        if(!s){if(completion)completion(NO,@"VM not running");return;}
        if(!s.task.running) {
            [s completeCurrentSharesSyncWithOK:NO error:@"VM not running" completion:completion];
            return;
        }
        NSDictionary *wdCfg=s.machine.editableConfiguration;
        NSArray *wdFolders=VIMActiveWindowsShares(wdCfg);
        NSString *backend=VIMWindowsSharedFolderBackend(s.machine.guest,wdCfg);
        if([backend isEqual:@"virtiofs"]) {
            s.sharedFolderServer.folders=@[];
            s.windowsSharesSyncPending=NO;
            [s completeCurrentSharesSyncWithOK:NO error:@"VirtIO-FS is unavailable and WebDAV fallback is disabled." completion:completion];
            return;
        }
        s.sharedFolderServer.folders=wdFolders;
        BOOL enabled=wdFolders.count>0&&s.sharedFolderServer.port>0&&s.networkLinkConnected&&[VIMNetworkMode(s.machine.configuration) isEqual:@"shared"];
        NSString *url=enabled?[NSString stringWithFormat:@"http://10.0.2.2:%u/",s.sharedFolderServer.port]:nil;
        if(!s.windowsAgent.isConnected) {
            s.windowsSharesSyncInFlight=NO;
            s.windowsSharesSyncPending=YES;
            [s finishPendingSharesSyncCompletionsWithOK:NO error:@"Guest Agent not connected"];
            if(completion)completion(NO,@"Guest Agent not connected");
            return;
        }
        s.windowsSharesSyncPending=NO;
        s.windowsSharesSyncInFlight=YES;
        [s.windowsSharesRetryTimer invalidate];s.windowsSharesRetryTimer=nil;
        [s.windowsAgent syncSharedFoldersURL:url enabled:enabled completion:^(BOOL ok,NSString *err){
            VIMSession *live=weakSelf;
            if(!live){if(completion)completion(ok,err);return;}
            if(ok) {
                live.windowsSharesRetryCount=0;
                live.windowsSharesLastError=nil;
            } else {
                live.windowsSharesLastError=err;
                [live.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] Shared folders sync failed (attempt %lu): %@\n",(unsigned long)(live.windowsSharesRetryCount+1),err?:@"unknown"] dataUsingEncoding:NSUTF8StringEncoding]];
                if(!live.windowsSharesSyncPending&&enabled&&live.windowsSharesRetryCount<4&&live.task.running&&live.windowsAgent.isConnected) {
                    live.windowsSharesRetryCount++;
                    NSTimeInterval backoff=3.0*(double)(1UL<<(live.windowsSharesRetryCount-1));
                    live.windowsSharesRetryTimer=[NSTimer scheduledTimerWithTimeInterval:backoff repeats:NO block:^(NSTimer *timer){
                        (void)timer;
                        VIMSession *retryS=weakSelf;
                        if(!retryS)return;
                        retryS.windowsSharesRetryTimer=nil;
                        if(retryS.task.running&&retryS.windowsAgent.isConnected&&!retryS.windowsSharesSyncInFlight)
                            [retryS syncWindowsSharedFoldersWithCompletion:nil];
                    }];
                }
            }
            [live completeCurrentSharesSyncWithOK:ok error:err completion:completion];
        }];
    };

    if(!self.virtioFsDeviceAttached) {
        syncWebDAV();
        return;
    }

    // Strict QMP-first -> COM2 ordering for 0 <-> N VirtIO-FS updates.
    NSError *writeErr=nil;
    [self writeVirtioFSSharesJSONForFolders:folders error:&writeErr];
    NSArray *qmpShares=[self qmpVirtioFSSharesPayloadFromConfigFolders:folders];
    self.windowsSharesSyncPending=NO;
    self.windowsSharesSyncInFlight=YES;
    [self.windowsSharesRetryTimer invalidate];self.windowsSharesRetryTimer=nil;
    [self.control execute:@"virtiofs-update-shares" arguments:@{@"id":@"vag_virtiofs0",@"shares":qmpShares} completion:^(id result,NSError *qmpErr){
        VIMSession *s=weakSelf;
        if(!s){if(completion)completion(NO,@"VM not running");return;}
        if(!s.task.running) {
            [s completeCurrentSharesSyncWithOK:NO error:@"VM not running" completion:completion];
            return;
        }
        if(qmpErr) {
            s.windowsSharesLastError=qmpErr.localizedDescription;
            [s.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] QMP virtiofs-update-shares failed: %@\n",qmpErr.localizedDescription?:@"unknown"] dataUsingEncoding:NSUTF8StringEncoding]];
            [s completeCurrentSharesSyncWithOK:NO error:qmpErr.localizedDescription completion:completion];
            return;
        }
        if([result isKindOfClass:NSDictionary.class]&&[result[@"generation"] isKindOfClass:NSNumber.class]) {
            s.virtioFsSharesGeneration=[result[@"generation"] unsignedLongLongValue];
        } else {
            s.virtioFsSharesGeneration++;
        }
        [s evaluateVirtioFSStateAndBanners];
        NSString *transport=[s effectiveSharedFolderTransport];
        if([transport isEqual:@"webdav"]) {
            s.windowsSharesSyncInFlight=NO;
            syncWebDAV();
            return;
        }
        s.sharedFolderServer.folders=@[];
        if(!s.windowsAgent.isConnected) {
            if(s.windowsSharesSyncPending) {
                [s completeCurrentSharesSyncWithOK:YES error:nil completion:completion];
            } else {
                s.windowsSharesSyncInFlight=NO;
                s.windowsSharesSyncPending=YES;
                [s finishPendingSharesSyncCompletionsWithOK:YES error:nil];
                if(completion)completion(YES,nil);
            }
            return;
        }
        uint64_t gen=s.virtioFsSharesGeneration;
        [s.windowsAgent notifyVirtioFSSharesUpdatedWithGeneration:gen count:qmpShares.count completion:^(BOOL ok,NSString *state,NSString *reason,NSInteger shareCount,NSString *err){
            (void)state;(void)reason;(void)shareCount;
            VIMSession *live=weakSelf;
            if(!live){if(completion)completion(ok,err);return;}
            if(ok) {
                live.windowsSharesRetryCount=0;
                live.windowsSharesLastError=nil;
                [live evaluateVirtioFSStateAndBanners];
            } else {
                live.windowsSharesLastError=err;
            }
            [live completeCurrentSharesSyncWithOK:ok error:err completion:completion];
        }];
    }];
}
- (VIMTransferHUDView *)ensureTransferHUD {
    NSView *content=self.window.contentView;
    if(!content||!self.displayView||self.displayView.superview!=content)return nil;
    [self.agentTransferHUDHideTimer invalidate];self.agentTransferHUDHideTimer=nil;
    self.agentTransferHUDGeneration++;
    if(self.agentTransferHUD&&self.agentTransferHUD.superview==content) {
        self.agentTransferHUD.alphaValue=1.0;
        self.agentTransferHUD.hidden=NO;
        return self.agentTransferHUD;
    }
    [self.agentTransferHUD removeFromSuperview];
    VIMTransferHUDView *hud=[VIMTransferHUDView new];
    hud.wantsLayer=YES;
    hud.layer.shadowColor=NSColor.blackColor.CGColor;
    hud.layer.shadowOpacity=0.30f;
    hud.layer.shadowRadius=12;
    hud.layer.shadowOffset=CGSizeMake(0,-4);
    hud.translatesAutoresizingMaskIntoConstraints=NO;
    NSVisualEffectView *material=[NSVisualEffectView new];
    material.material=NSVisualEffectMaterialHUDWindow;
    material.blendingMode=NSVisualEffectBlendingModeWithinWindow;
    material.state=NSVisualEffectStateActive;
    material.wantsLayer=YES;
    material.layer.cornerRadius=12;
    material.layer.masksToBounds=YES;
    material.layer.borderWidth=1.0;
    material.layer.borderColor=[NSColor.separatorColor colorWithAlphaComponent:0.25].CGColor;
    material.translatesAutoresizingMaskIntoConstraints=NO;
    [hud addSubview:material];
    NSImageView *icon=[NSImageView imageViewWithImage:[NSImage imageWithSystemSymbolName:@"arrow.down.doc.fill" accessibilityDescription:nil]];
    icon.contentTintColor=NSColor.controlAccentColor;
    icon.translatesAutoresizingMaskIntoConstraints=NO;
    NSTextField *title=[NSTextField labelWithString:@""];
    title.font=[NSFont systemFontOfSize:12.5 weight:NSFontWeightSemibold];
    title.lineBreakMode=NSLineBreakByTruncatingMiddle;
    [title setContentCompressionResistancePriority:NSLayoutPriorityDefaultLow forOrientation:NSLayoutConstraintOrientationHorizontal];
    NSButton *cancel=[NSButton buttonWithImage:[NSImage imageWithSystemSymbolName:@"xmark.circle.fill" accessibilityDescription:VIMLocalized(@"common.cancel", @"Cancel")] target:self action:@selector(cancelActiveFileTransfer:)];
    cancel.bordered=NO;
    cancel.contentTintColor=NSColor.secondaryLabelColor;
    cancel.toolTip=VIMLocalized(@"session.transfer.cancel-tooltip", @"Cancel file transfer");
    [cancel setAccessibilityLabel:VIMLocalized(@"common.cancel", @"Cancel")];
    cancel.translatesAutoresizingMaskIntoConstraints=NO;
    NSStackView *topRow=[NSStackView stackViewWithViews:@[icon,title,cancel]];
    topRow.orientation=NSUserInterfaceLayoutOrientationHorizontal;
    topRow.alignment=NSLayoutAttributeCenterY;
    topRow.spacing=8;
    NSProgressIndicator *bar=[NSProgressIndicator new];
    bar.style=NSProgressIndicatorStyleBar;
    bar.controlSize=NSControlSizeSmall;
    bar.indeterminate=NO;
    bar.minValue=0.0;
    bar.maxValue=100.0;
    bar.doubleValue=0.0;
    bar.accessibilityLabel=VIMLocalized(@"session.transfer.progress-label", @"File transfer progress");
    NSTextField *bytesField=[NSTextField labelWithString:@""];
    bytesField.font=[NSFont monospacedDigitSystemFontOfSize:11 weight:NSFontWeightRegular];
    bytesField.textColor=NSColor.secondaryLabelColor;
    NSTextField *speedField=[NSTextField labelWithString:@""];
    speedField.font=[NSFont monospacedDigitSystemFontOfSize:11 weight:NSFontWeightRegular];
    speedField.textColor=NSColor.secondaryLabelColor;
    speedField.alignment=NSTextAlignmentRight;
    NSView *spacer=[NSView new];
    [spacer setContentHuggingPriority:NSLayoutPriorityDefaultLow forOrientation:NSLayoutConstraintOrientationHorizontal];
    NSStackView *bottomRow=[NSStackView stackViewWithViews:@[bytesField,spacer,speedField]];
    bottomRow.orientation=NSUserInterfaceLayoutOrientationHorizontal;
    bottomRow.alignment=NSLayoutAttributeCenterY;
    bottomRow.spacing=6;
    NSStackView *stack=[NSStackView stackViewWithViews:@[topRow,bar,bottomRow]];
    stack.orientation=NSUserInterfaceLayoutOrientationVertical;
    stack.alignment=NSLayoutAttributeLeading;
    stack.spacing=6;
    stack.translatesAutoresizingMaskIntoConstraints=NO;
    [material addSubview:stack];
    [content addSubview:hud positioned:NSWindowAbove relativeTo:self.displayView];
    [NSLayoutConstraint activateConstraints:@[
        [hud.widthAnchor constraintEqualToConstant:320],
        [hud.trailingAnchor constraintEqualToAnchor:content.trailingAnchor constant:-20],
        [hud.bottomAnchor constraintEqualToAnchor:content.bottomAnchor constant:-20],
        [material.leadingAnchor constraintEqualToAnchor:hud.leadingAnchor],
        [material.trailingAnchor constraintEqualToAnchor:hud.trailingAnchor],
        [material.topAnchor constraintEqualToAnchor:hud.topAnchor],
        [material.bottomAnchor constraintEqualToAnchor:hud.bottomAnchor],
        [stack.leadingAnchor constraintEqualToAnchor:material.leadingAnchor constant:14],
        [stack.trailingAnchor constraintEqualToAnchor:material.trailingAnchor constant:-14],
        [stack.topAnchor constraintEqualToAnchor:material.topAnchor constant:12],
        [stack.bottomAnchor constraintEqualToAnchor:material.bottomAnchor constant:-12],
        [topRow.widthAnchor constraintEqualToAnchor:stack.widthAnchor],
        [bar.widthAnchor constraintEqualToAnchor:stack.widthAnchor],
        [bottomRow.widthAnchor constraintEqualToAnchor:stack.widthAnchor],
        [icon.widthAnchor constraintEqualToConstant:16],
        [icon.heightAnchor constraintEqualToConstant:16],
        [cancel.widthAnchor constraintEqualToConstant:20],
        [cancel.heightAnchor constraintEqualToConstant:20],
    ]];
    hud.displayView=self.displayView;
    hud.iconView=icon;
    hud.titleField=title;
    hud.cancelButton=cancel;
    hud.progressBar=bar;
    hud.bytesField=bytesField;
    hud.speedField=speedField;
    self.agentTransferHUD=hud;
    [self.displayView refreshNativeCursor];
    return hud;
}
- (void)hideTransferHUDAfterDelay:(NSTimeInterval)delay {
    [self.agentTransferHUDHideTimer invalidate];
    NSUInteger gen=self.agentTransferHUDGeneration;
    __weak VIMSession *weakSelf=self;
    self.agentTransferHUDHideTimer=[NSTimer scheduledTimerWithTimeInterval:delay repeats:NO block:^(NSTimer *timer){
        VIMSession *s=weakSelf;
        if(!s||s.agentTransferHUDGeneration!=gen)return;
        s.agentTransferHUDHideTimer=nil;
        VIMTransferHUDView *hud=s.agentTransferHUD;
        if(!hud)return;
        [NSAnimationContext runAnimationGroup:^(NSAnimationContext *ctx){
            ctx.duration=0.25;
            hud.animator.alphaValue=0.0;
        } completionHandler:^{
            VIMSession *live=weakSelf;
            if(live&&live.agentTransferHUDGeneration==gen&&live.agentTransferHUD==hud) {
                [hud removeFromSuperview];
                live.agentTransferHUD=nil;
                [live.displayView refreshNativeCursor];
            }
        }];
    }];
}
- (void)refreshTransferHUD {
    if(!self.activeFileDrops.count)return;
    VIMTransferHUDView *hud=[self ensureTransferHUD];
    if(!hud)return;
    uint64_t total=0,transferred=0;
    NSUInteger itemCount=0;
    NSString *singleTitle=nil;
    double totalBPS=0.0;
    for(NSMutableDictionary *drop in self.activeFileDrops.allValues) {
        total+=[drop[@"totalBytes"] unsignedLongLongValue];
        transferred+=[drop[@"transferred"] unsignedLongLongValue];
        itemCount+=[drop[@"fileCount"] unsignedIntegerValue];
        if(!singleTitle)singleTitle=drop[@"title"];
        totalBPS+=[drop[@"bps"] doubleValue];
    }
    hud.iconView.image=[NSImage imageWithSystemSymbolName:@"arrow.down.doc.fill" accessibilityDescription:nil];
    hud.iconView.contentTintColor=NSColor.controlAccentColor;
    hud.cancelButton.hidden=NO;
    if(self.activeFileDrops.count==1&&singleTitle.length) {
        hud.titleField.stringValue=singleTitle;
    } else {
        hud.titleField.stringValue=[NSString stringWithFormat:VIMLocalized(@"session.transfer.items-count", @"Transferring %lu items…"),(unsigned long)MAX((NSUInteger)1,itemCount)];
    }
    if(total>0) {
        if(hud.progressBar.indeterminate){[hud.progressBar stopAnimation:nil];hud.progressBar.indeterminate=NO;}
        double pct=MIN(100.0,((double)transferred/(double)total)*100.0);
        hud.progressBar.doubleValue=pct;
        hud.bytesField.stringValue=[NSString stringWithFormat:@"%@ / %@",VIMFormatByteCount(MIN(transferred,total)),VIMFormatByteCount(total)];
    } else {
        if(!hud.progressBar.indeterminate){hud.progressBar.indeterminate=YES;[hud.progressBar startAnimation:nil];}
        hud.bytesField.stringValue=VIMLocalized(@"session.transfer.preparing", @"Preparing…");
    }
    if(totalBPS>=1024.0) {
        hud.speedField.stringValue=[NSString stringWithFormat:VIMLocalized(@"session.transfer.rate-per-sec", @"%@/s"),VIMFormatByteCount((uint64_t)totalBPS)];
    } else {
        hud.speedField.stringValue=@"";
    }
}
- (void)updateFileTransferProgressForDropID:(NSString *)dropID
                           bytesTransferred:(uint64_t)bytesTransferred
                                 totalBytes:(uint64_t)totalBytes
                                currentName:(nullable NSString *)currentName {
    if(!dropID.length)return;
    NSMutableDictionary *drop=self.activeFileDrops[dropID];
    if(!drop||[drop[@"cancelled"] boolValue])return;
    uint64_t prev=[drop[@"transferred"] unsignedLongLongValue];
    uint64_t next=MAX(prev,bytesTransferred);
    uint64_t knownTotal=[drop[@"totalBytes"] unsignedLongLongValue];
    if(totalBytes>knownTotal){knownTotal=totalBytes;drop[@"totalBytes"]=@(knownTotal);}
    if(knownTotal>0&&next>knownTotal)next=knownTotal;
    drop[@"transferred"]=@(next);
    if(currentName.length&&[drop[@"fileCount"] unsignedIntegerValue]==1)drop[@"title"]=currentName.lastPathComponent;
    NSTimeInterval now=NSProcessInfo.processInfo.systemUptime;
    NSTimeInterval lastTime=[drop[@"lastRateTime"] doubleValue];
    uint64_t lastBytes=[drop[@"lastRateBytes"] unsignedLongLongValue];
    NSTimeInterval startTime=[drop[@"startTime"] doubleValue];
    if(lastTime>0&&(now-lastTime)>=0.15&&next>=lastBytes) {
        double inst=(double)(next-lastBytes)/(now-lastTime);
        double oldBPS=[drop[@"bps"] doubleValue];
        drop[@"bps"]=@(oldBPS>0?(0.35*inst+0.65*oldBPS):inst);
        drop[@"lastRateTime"]=@(now);
        drop[@"lastRateBytes"]=@(next);
    } else if(startTime>0&&(now-startTime)>=0.10&&next>0&&[drop[@"bps"] doubleValue]<=0) {
        drop[@"bps"]=@((double)next/(now-startTime));
        drop[@"lastRateTime"]=@(now);
        drop[@"lastRateBytes"]=@(next);
    }
    [self refreshTransferHUD];
}
- (void)finishFileTransferForDropID:(NSString *)dropID succeeded:(BOOL)succeeded cancelled:(BOOL)cancelled {
    NSMutableDictionary *drop=dropID.length?self.activeFileDrops[dropID]:nil;
    uint64_t finishedTotal=[drop[@"totalBytes"] unsignedLongLongValue];
    NSUInteger finishedCount=[drop[@"fileCount"] unsignedIntegerValue];
    if(dropID.length)[self.activeFileDrops removeObjectForKey:dropID];
    if(self.activeFileDrops.count>0) {
        [self refreshTransferHUD];
        return;
    }
    if(!succeeded&&!cancelled) {
        [self.agentTransferHUDHideTimer invalidate];self.agentTransferHUDHideTimer=nil;
        [self.agentTransferHUD removeFromSuperview];self.agentTransferHUD=nil;
        return;
    }
    VIMTransferHUDView *hud=[self ensureTransferHUD];
    if(!hud)return;
    if(hud.progressBar.indeterminate){[hud.progressBar stopAnimation:nil];hud.progressBar.indeterminate=NO;}
    hud.cancelButton.hidden=YES;
    hud.speedField.stringValue=@"";
    if(cancelled) {
        hud.iconView.image=[NSImage imageWithSystemSymbolName:@"xmark.circle.fill" accessibilityDescription:nil];
        hud.iconView.contentTintColor=NSColor.secondaryLabelColor;
        hud.titleField.stringValue=VIMLocalized(@"session.transfer.cancelled", @"Transfer Cancelled");
        hud.bytesField.stringValue=@"";
        [self hideTransferHUDAfterDelay:1.2];
    } else {
        hud.iconView.image=[NSImage imageWithSystemSymbolName:@"checkmark.circle.fill" accessibilityDescription:nil];
        hud.iconView.contentTintColor=NSColor.systemGreenColor;
        hud.titleField.stringValue=VIMLocalized(@"session.transfer.complete", @"Transfer Complete");
        hud.progressBar.doubleValue=100.0;
        hud.bytesField.stringValue=finishedTotal>0?VIMFormatByteCount(finishedTotal):
            [NSString stringWithFormat:VIMLocalized(@"session.transfer.completed-items", @"%lu items transferred"),(unsigned long)MAX((NSUInteger)1,finishedCount)];
        [self hideTransferHUDAfterDelay:1.8];
    }
}
- (void)cancelActiveFileTransfer:(id)sender {
    (void)sender;
    NSArray<NSString *> *dropIDs=[self.activeFileDrops.allKeys copy];
    for(NSString *dropID in dropIDs) {
        NSMutableDictionary *drop=self.activeFileDrops[dropID];
        drop[@"cancelled"]=@YES;
        if([drop[@"isWebDAV"] boolValue])[self.sharedFolderServer revokeDropToken:dropID];
        [self.windowsAgent sendCancelDropWithID:dropID];
    }
    [self.activeFileDrops removeAllObjects];
    [self finishFileTransferForDropID:nil succeeded:NO cancelled:YES];
    [self.window makeFirstResponder:self.displayView];
}
- (void)handleDroppedHostFiles:(NSArray<NSURL *> *)urls atNormalizedPoint:(CGPoint)normalizedPoint {
    (void)normalizedPoint;
    if(!self.machine.windowsGuest)return;
    [self performWindowsFileDrop:urls completion:nil];
}
- (void)performWindowsFileDrop:(NSArray<NSURL *> *)urls completion:(void (^_Nullable)(BOOL ok,NSArray<NSString *> *_Nullable saved,NSString *_Nullable err))completion {
    if(!self.task.running||!urls.count){if(completion)completion(NO,nil,@"No files");return;}
    if(!self.windowsAgent.isConnected) {
        if(completion)completion(NO,nil,@"Windows Guest Agent is not connected");
        else VIMPresentError(VIMSessionError(VIMLocalized(@"session.install-guest-tools-to-drop-files", @"Install and start ChimeraVM Guest Tools in Windows to drag and drop files.")),self.window);
        return;
    }
    BOOL canHTTP=self.sharedFolderServer.port>0&&self.networkLinkConnected&&[VIMNetworkMode(self.machine.configuration) isEqual:@"shared"];
    VIMSharedFolderServer *server=self.sharedFolderServer;
    NSArray<NSURL *> *urlsCopy=[urls copy];
    __weak VIMSession *weakSelf=self;
    if(canHTTP&&server) {
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
            NSArray<NSDictionary *> *entries=nil;
            uint64_t totalBytes=0;
            NSString *dropID=[server registerDropTokenForURLs:urlsCopy entries:&entries totalBytes:&totalBytes];
            dispatch_async(dispatch_get_main_queue(),^{
                VIMSession *s=weakSelf;
                if(!s||!s.task.running||!dropID.length||!entries.count) {
                    if(dropID.length)[server revokeDropToken:dropID];
                    if(completion)completion(NO,nil,@"No transferable files");
                    return;
                }
                NSUInteger fileCount=0;
                NSString *firstName=nil;
                for(NSDictionary *e in entries) {
                    if(![e[@"dir"] boolValue]) {
                        fileCount++;
                        if(!firstName)firstName=[e[@"rel"] lastPathComponent];
                    }
                }
                if(!firstName)firstName=[entries.firstObject[@"rel"] lastPathComponent]?:@"";
                NSUInteger topCount=urlsCopy.count;
                NSString *displayTitle=(topCount==1&&fileCount<=1)?firstName:
                    [NSString stringWithFormat:VIMLocalized(@"session.transfer.items-count", @"Transferring %lu items…"),(unsigned long)MAX((NSUInteger)1,fileCount?:topCount)];
                NSTimeInterval now=NSProcessInfo.processInfo.systemUptime;
                NSMutableDictionary *dropState=[@{
                    @"isWebDAV":@YES,
                    @"totalBytes":@(totalBytes),
                    @"transferred":@0ULL,
                    @"fileCount":@(MAX((NSUInteger)1,fileCount?:topCount)),
                    @"title":displayTitle,
                    @"startTime":@(now),
                    @"lastRateTime":@(now),
                    @"lastRateBytes":@0ULL,
                    @"bps":@0.0,
                    @"cancelled":@NO,
                } mutableCopy];
                s.activeFileDrops[dropID]=dropState;
                [s refreshTransferHUD];
                NSString *baseURL=[NSString stringWithFormat:@"http://10.0.2.2:%u/_vag_drop/%@/",server.port,dropID];
                [s.windowsAgent sendDroppedFiles:entries baseURL:baseURL dropID:dropID completion:^(BOOL ok,NSArray<NSString *> *saved,NSString *err){
                    [server revokeDropToken:dropID];
                    VIMSession *live=weakSelf;
                    BOOL wasCancelled=[dropState[@"cancelled"] boolValue];
                    if(live)[live finishFileTransferForDropID:dropID succeeded:ok&&!wasCancelled cancelled:wasCancelled];
                    if(!ok&&!wasCancelled&&!completion)
                        VIMPresentError(VIMSessionError(err?:VIMLocalized(@"session.drop-files-failed", @"Could not transfer dropped files.")),live.window);
                    if(completion)completion(ok&&!wasCancelled,saved,err);
                }];
            });
        });
        return;
    }
    // Non-shared or offline network: backpressured inline COM2 fallback for a single <= 16 MiB file (no /tmp copy).
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
        NSMutableArray<NSURL *> *regularFiles=[NSMutableArray new];
        BOOL hasDir=NO;
        uint64_t singleSize=0;
        for(NSURL *url in urlsCopy) {
            if(!url.isFileURL)continue;
            struct stat st;
            if(lstat(url.path.fileSystemRepresentation,&st)!=0||S_ISLNK(st.st_mode))continue;
            if(S_ISDIR(st.st_mode)){hasDir=YES;break;}
            if(S_ISREG(st.st_mode)){[regularFiles addObject:url];singleSize=(uint64_t)st.st_size;}
        }
        NSData *inlineData=nil;
        NSString *relName=nil;
        BOOL eligible=(!hasDir&&regularFiles.count==1&&singleSize<=16ULL*1024ULL*1024ULL);
        NSError *readErr=nil;
        if(eligible) {
            NSURL *fileURL=regularFiles.firstObject;
            relName=fileURL.path.lastPathComponent;
            inlineData=[NSData dataWithContentsOfURL:fileURL options:0 error:&readErr];
        }
        dispatch_async(dispatch_get_main_queue(),^{
            VIMSession *s=weakSelf;
            if(!s||!s.task.running){if(completion)completion(NO,nil,@"VM not running");return;}
            if(!hasDir&&!regularFiles.count){if(completion)completion(NO,nil,@"No transferable files");return;}
            if(!eligible) {
                NSString *msg=VIMLocalized(@"session.drop-requires-shared-network", @"Connect Shared Network to drop folders or files larger than 16 MB.");
                if(!completion)VIMPresentError(VIMSessionError(msg),s.window);
                if(completion)completion(NO,nil,msg);
                return;
            }
            if(!inlineData) {
                NSString *msg=readErr.localizedDescription?:VIMLocalized(@"session.drop-file-failed", @"Could not transfer dropped file.");
                if(!completion)VIMPresentError(VIMSessionError(msg),s.window);
                if(completion)completion(NO,nil,msg);
                return;
            }
            NSString *dropID=NSUUID.UUID.UUIDString;
            NSTimeInterval now=NSProcessInfo.processInfo.systemUptime;
            NSMutableDictionary *dropState=[@{
                @"isWebDAV":@NO,
                @"totalBytes":@(inlineData.length),
                @"transferred":@0ULL,
                @"fileCount":@1,
                @"title":relName?:@"",
                @"startTime":@(now),
                @"lastRateTime":@(now),
                @"lastRateBytes":@0ULL,
                @"bps":@0.0,
                @"cancelled":@NO,
            } mutableCopy];
            s.activeFileDrops[dropID]=dropState;
            [s refreshTransferHUD];
            [s.windowsAgent sendDroppedFileInline:inlineData relativePath:relName dropID:dropID completion:^(BOOL ok,NSArray<NSString *> *saved,NSString *err){
                VIMSession *live=weakSelf;
                BOOL wasCancelled=[dropState[@"cancelled"] boolValue];
                if(live)[live finishFileTransferForDropID:dropID succeeded:ok&&!wasCancelled cancelled:wasCancelled];
                if(!ok&&!wasCancelled&&!completion)
                    VIMPresentError(VIMSessionError(err?:VIMLocalized(@"session.drop-file-failed", @"Could not transfer dropped file.")),live.window);
                if(completion)completion(ok&&!wasCancelled,saved,err);
            }];
        });
    });
}
+ (nullable NSString *)guestToolsISOPath {
    NSString *envPath=NSProcessInfo.processInfo.environment[@"VIM_GUEST_TOOLS_ISO"];
    if(envPath.length&&[NSFileManager.defaultManager isReadableFileAtPath:envPath])return envPath;
    NSMutableArray *directories=[NSMutableArray array];
    NSString *resources=NSBundle.mainBundle.resourcePath;
    if(resources.length)[directories addObject:[resources stringByAppendingPathComponent:@"Runtime"]];
    NSString *root=VIMDevelopmentSourceRoot();
    if(root.length) {
        [directories addObject:[root stringByAppendingPathComponent:@"Build/Win7-Drivers"]];
        [directories addObject:[root stringByAppendingPathComponent:@"Source/Build/Win7-Drivers"]];
    }
    for(NSString *directory in directories) {
        for(NSString *name in @[@"ChimeraVMTools.iso",@"VirtualAeroGlassTools.iso"]) {
            NSString *candidate=[directory stringByAppendingPathComponent:name];
            if([NSFileManager.defaultManager isReadableFileAtPath:candidate])return candidate;
        }
    }
    return nil;
}
+ (BOOL)isGuestToolsISOPath:(nullable NSString *)path {
    if(!path.length)return NO;
    NSString *toolsISO=[self guestToolsISOPath];
    if(toolsISO.length&&[path isEqualToString:toolsISO])return YES;
    return [@[@"chimeravmtools.iso",@"virtualaeroglasstools.iso"] containsObject:path.lastPathComponent.lowercaseString];
}
- (NSString *)guestToolsISOPath {
    return [VIMSession guestToolsISOPath];
}
- (void)mountGuestToolsWithCompletion:(void (^)(NSString *_Nullable isoPath,NSUInteger slot,NSError *_Nullable error))completion {
    NSString *isoPath=[self guestToolsISOPath];
    if(!isoPath.length) {
        completion(nil,NSNotFound,VIMSessionError(VIMLocalized(@"session.guest-tools-iso-missing", @"Guest Tools disc image is missing from this app.")));
        return;
    }
    if(!self.windowsAgent.isConnected&&self.control) {
        __weak VIMSession *archWeak=self;
        VIMProbeWindowsArchitecture(self.control,^(NSString *arch){
            VIMSession *s=archWeak;
            if(!s||!s.log)return;
            [s.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] Probed Windows kernel architecture before mounting Guest Tools: %@\n",arch?:@"unknown"] dataUsingEncoding:NSUTF8StringEncoding]];
        });
    }
    for(NSDictionary *img in [VIMSession connectedImagesForMachine:self.machine]) {
        if([img[@"Path"] isEqualToString:isoPath]) {
            self.guestToolsISOMountedThisBoot=YES;
            completion(isoPath,[img[@"Slot"] unsignedIntegerValue],nil);
            return;
        }
    }
    NSUInteger targetSlot=NSNotFound;
    for(NSUInteger slot=0;slot<VIMImageSlotCount;slot++) {
        if(![VIMSession imageRecordForMachine:self.machine slot:slot]){targetSlot=slot;break;}
    }
    if(targetSlot==NSNotFound) {
        completion(nil,NSNotFound,VIMSessionError(VIMLocalized(@"session.all-cd-slots-in-use", @"All four CD/DVD image slots are in use. Disconnect an image first.")));
        return;
    }
    __weak VIMSession *weakSelf=self;
    [VIMSession insertImage:isoPath slot:targetSlot machine:self.machine completion:^(NSError *error){
        VIMSession *s=weakSelf;
        if(!error&&s)s.guestToolsISOMountedThisBoot=YES;
        completion(error?nil:isoPath,targetSlot,error);
    }];
}
- (void)presentInstallGuestToolsInWindow:(nullable NSWindow *)presentWindow {
    if(!self.machine.windowsGuest||!self.task.running)return;
    NSWindow *hostWindow=presentWindow?:self.window?:NSApp.mainWindow;
    [self mountGuestToolsWithCompletion:^(NSString *isoPath,NSUInteger slot,NSError *error){
        if(error){VIMPresentError(error,hostWindow);return;}
        NSAlert *alert=[NSAlert new];
        alert.messageText=VIMLocalized(@"session.guest-tools-cd-inserted", @"Guest Tools CD Inserted");
        alert.informativeText=VIMLocalized(@"session.guest-tools-cd-inserted-info", @"Open the ChimeraVM Tools drive in Windows Explorer and run Setup.exe to install graphics drivers and integration tools.");
        [alert addButtonWithTitle:VIMLocalized(@"common.ok", @"OK")];
        VIMPresentAlert(alert,hostWindow,nil);
    }];
}
- (IBAction)installGuestTools:(id)sender {
    (void)sender;
    [self presentInstallGuestToolsInWindow:self.window];
}
- (void)updateClipboardForBoot:(NSString *)boot {
    [self updateBridgeForBoot:boot displayPowerOnly:YES];
    [self updateBridgeForBoot:boot displayPowerOnly:NO];
}
- (void)updateBridgeForBoot:(NSString *)boot displayPowerOnly:(BOOL)powerOnly {
    // Installer VGA's legacy wire reader does not implement PVG power requests.
    // Do not send them into that unaccelerated producer.
    if(powerOnly&&(self.displayView.softwareCursor||self.machine.preMetalGuest))return;
    NSDictionary *settings=self.machine.editableConfiguration;
    BOOL enabled=!settings[@"ClipboardEnabled"]||[settings[@"ClipboardEnabled"] isEqual:@YES];
    if(!powerOnly)self.clipboardSharingEnabled=enabled;
    if(!powerOnly&&!enabled){[self.clipboard stop];self.clipboard=nil;self.clipboardConfiguredBoot=nil;self.clipboardRetryAfter=nil;return;}
    if(!boot.length||(!powerOnly&&!self.clipboardUID)||!self.task.running||self.preparing||self.preparationRequested||self.installationRequested||self.clipboardPending||self.diagnosticPending||self.guestPending||self.bootPolicyPending)return;
    VIMClipboardBridge *current=powerOnly?self.powerBridge:self.clipboard;
    if(current.isConnected&&[boot isEqual:powerOnly?self.powerConfiguredBoot:self.clipboardConfiguredBoot])return;
    if((powerOnly?self.powerRetryAfter:self.clipboardRetryAfter).timeIntervalSinceNow>0)return;
    NSError *failure=nil;
    if(!current) {
        current=[VIMClipboardBridge new];current.displayPowerOnly=powerOnly;
        if(powerOnly)self.powerBridge=current;else self.clipboard=current;
        __weak VIMSession *weakSelf=self;
        // This is evaluated by the 200 ms pasteboard timer and every receive.
        // Settings changes explicitly call updateClipboardForBoot; never read
        // PendingConfiguration.plist from a removable disk in this hot path.
        current.exchangeAllowed=^BOOL{VIMSession *session=weakSelf;return !powerOnly&&session&&session.task.running&&NSApp.active&&session.window.keyWindow&&!session.displayView.displaySleeping&&session.clipboardSharingEnabled;};
        current.displayPowerChanged=^(BOOL sleeping){if(powerOnly)[weakSelf.displayConnection requestDisplaySleeping:sleeping];};
        __weak VIMClipboardBridge *bridge=current;
        current.connectionLost=^{
            VIMSession *session=weakSelf;
            if(!session.task.running||!bridge||(powerOnly?session.powerBridge:session.clipboard)!=bridge)return;
            [bridge stop];
            if(powerOnly){session.powerBridge=nil;session.powerConfiguredBoot=nil;session.powerRetryAfter=[NSDate dateWithTimeIntervalSinceNow:60];[session.displayConnection requestDisplaySleeping:NO];}
            else {session.clipboard=nil;session.clipboardConfiguredBoot=nil;session.clipboardRetryAfter=[NSDate dateWithTimeIntervalSinceNow:60];}
            if(!powerOnly){session.clipboardUID=nil;session.usernameBoot=nil;}
            // Re-observe the console before provisioning: after logout, the
            // old UID/token is not authority to restart a GUI helper.
            [session refreshGuestStatus];
        };
    }
    if(![current startWithSocketPath:[self.runtimeDirectory stringByAppendingPathComponent:powerOnly?@"displaypower":@"clipboard"] error:&failure]) {
        [current stop];
        if(powerOnly){self.powerBridge=nil;self.powerRetryAfter=[NSDate dateWithTimeIntervalSinceNow:60];}
        else {self.clipboard=nil;self.clipboardRetryAfter=[NSDate dateWithTimeIntervalSinceNow:60];}return;
    }
    NSString *token=current.token,*configName=powerOnly?@"DisplayPower.json":@"Clipboard.json";
    NSData *data=[NSJSONSerialization dataWithJSONObject:@{@"UID":self.clipboardUID?:@0,@"Transport":self.machine.preMetalGuest?@"isa-serial":@"virtio-serial",@"Token":token,@"DisplayPowerOnly":@(powerOnly)} options:0 error:NULL];
    NSURL *configuration=[NSURL fileURLWithPath:[self.runtimeDirectory stringByAppendingPathComponent:configName]];
    if(![data writeToURL:configuration options:NSDataWritingAtomic error:NULL])return;
    [NSFileManager.defaultManager setAttributes:@{NSFilePosixPermissions:@0600} ofItemAtPath:configuration.path error:NULL];
    NSURL *tools=[NSBundle.mainBundle.resourceURL URLByAppendingPathComponent:self.machine.preMetalGuest?[@"Runtime/OpenGLGuests/" stringByAppendingString:self.machine.guest]:@"Runtime/GuestTools"];
    self.clipboardPending=YES;
    if(powerOnly)self.powerRetryAfter=[NSDate dateWithTimeIntervalSinceNow:60];else self.clipboardRetryAfter=[NSDate dateWithTimeIntervalSinceNow:60];
    __weak VIMSession *weakSelf=self;
    __block NSString *step=@"transfer";
    void (^finish)(BOOL)=^(BOOL ok){
        VIMSession *session=weakSelf;session.clipboardPending=NO;
        VIMClipboardBridge *bridge=powerOnly?session.powerBridge:session.clipboard;
        if(![bridge.token isEqual:token])return;
        if(ok){if(powerOnly)session.powerConfiguredBoot=boot;else {session.clipboardFailure=nil;session.clipboardConfiguredBoot=boot;}[bridge awaitGuestHandshake];}
        else {
            NSString *message=[NSString stringWithFormat:@"Guest %@ %@ did not finish.",powerOnly?@"display-power observer":@"clipboard",step];
            if(![session.clipboardFailure isEqual:message])[session.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] %@\n",message] dataUsingEncoding:NSUTF8StringEncoding]];
            [bridge stop];if(powerOnly)session.powerBridge=nil;else {session.clipboardFailure=message;session.clipboard=nil;}
        }
        // Let the independent clipboard provision after display setup releases
        // ownership; do not wait another minute or race the guest-agent channel.
        if(powerOnly&&ok)[session updateBridgeForBoot:boot displayPowerOnly:NO];
        if(!powerOnly&&ok)[session restoreDisplaySelectionForBoot:boot];
    };
    if(self.machine.preMetalGuest){
        step=@"installed GUI helper setup";
        [self.guestAgent runExecutable:@"/Library/Application Support/Virtual Intel Mac/GuestTools/guest-clipboard" arguments:@[@"--provision-stdin"] standardInput:data timeout:0 completion:^(NSDictionary *result,NSError *error){
            if(result[@"exitcode"])step=[NSString stringWithFormat:@"installed GUI helper setup (exit %@)",result[@"exitcode"]];
            finish(!error&&[result[@"exitcode"] isEqual:@0]);
        }];return;
    }
    [self.guestAgent stageFiles:@{@"guest-clipboard":[tools URLByAppendingPathComponent:@"guest-clipboard"],configName:configuration}
        progress:nil completion:^(NSDictionary *receipt,NSError *error){
        VIMSession *session=weakSelf;
        if(error||!session.task.running||![(powerOnly?session.powerBridge:session.clipboard).token isEqual:token]){finish(NO);return;}
        step=@"executable preparation";
        NSString *directory=receipt[@"Directory"],*helper=[directory stringByAppendingPathComponent:@"guest-clipboard"];
        [session.guestAgent runExecutable:@"/bin/chmod" arguments:@[@"0700",helper] timeout:10 completion:^(NSDictionary *mode,NSError *issue){
            if(issue||![mode[@"exitcode"] isEqual:@0]){finish(NO);return;}
            step=@"private configuration preparation";
            NSString *configuration=[directory stringByAppendingPathComponent:configName];
            // guest-file-open follows the agent's umask, not the source file's
            // mode. Tighten the private configuration explicitly before its
            // native validator reads it (the staging directory is root-only).
            [weakSelf.guestAgent runExecutable:@"/bin/chmod" arguments:@[@"0600",configuration] timeout:10 completion:^(NSDictionary *privacy,NSError *privacyError){
                if(privacyError||![privacy[@"exitcode"] isEqual:@0]){finish(NO);return;}
                step=@"GUI helper setup";
                [weakSelf.guestAgent runExecutable:helper arguments:@[@"--provision",configuration] timeout:30 completion:^(NSDictionary *result,NSError *problem){
                    if(result[@"exitcode"])step=[NSString stringWithFormat:@"GUI helper setup (exit %@)",result[@"exitcode"]];
                    finish(!problem&&[result[@"exitcode"] isEqual:@0]);
                }];
            }];
        }];
    }];
}
+ (void)setNetworkConnected:(BOOL)connected machine:(VIMMachine *)machine completion:(void (^)(NSError *))completion {
    VIMSession *session=sessions[SessionKey(machine)];
    if(!session.task.running){completion(nil);return;}
    [session.control execute:@"set_link" arguments:@{@"name":@"ethernet",@"up":@(connected)} completion:^(id result,NSError *error){
        if(!error){session.networkLinkConnected=connected;if(!connected)session.guestIPAddresses=nil;
            [NSNotificationCenter.defaultCenter postNotificationName:@"VIMNetworkChanged" object:machine];
            if(connected)[session refreshGuestStatus];
            if(session.machine.windowsGuest&&![[session effectiveSharedFolderTransport] isEqual:@"virtiofs"]) {
                session.windowsSharesRetryCount=0;
                [session.windowsSharesRetryTimer invalidate];session.windowsSharesRetryTimer=nil;
                session.windowsSharesLastError=nil;
                if(session.windowsAgent.isConnected)[session syncWindowsSharedFoldersWithCompletion:nil];
            }
        }completion(error);
    }];
}
+ (NSDictionary *)networkDetailsForMachine:(VIMMachine *)machine {
    VIMSession *session=sessions[SessionKey(machine)];BOOL running=session.task.running;
    NSDictionary *config=running?session.machine.configuration:machine.editableConfiguration;
    NSString *mode=VIMNetworkMode(config),*host=nil;
    if([mode isEqual:@"shared"])host=@"10.0.2.2";
    else if(running)host=[mode isEqual:@"bridged"]?VIMNetworkHostAddress(session.networkClient.details[@"BridgeInterface"]):session.networkClient.details[@"HostAddress"];
    BOOL connected=running&&session.networkLinkConnected;
    return @{@"Mode":mode,@"Running":@(running),@"Connected":@(connected),@"HostAddress":host?:@"",@"GuestAddresses":connected?(session.guestIPAddresses?:@[]):@[]};
}
+ (void)changeNetworkMode:(NSString *)mode connected:(BOOL)connected machine:(VIMMachine *)machine window:(NSWindow *)window completion:(void (^)(NSError *))completion {
    VIMSession *session=sessions[SessionKey(machine)];BOOL different=session.task.running&&![VIMNetworkMode(session.machine.configuration) isEqual:mode];
    NSError *error=nil;
    if(![machine saveSettings:@{@"NetworkMode":mode,@"NetworkConnected":@(connected)} error:&error]){completion(error);return;}
    if(different&&connected) {
        NSAlert *alert=[NSAlert new];alert.messageText=VIMLocalized(@"session.restart-to-change-networks", @"Restart to change networks");alert.informativeText=VIMLocalized(@"session.your-network-selection-is-saved-and-will-take-effect-the", @"Your network selection is saved and will take effect the next time this virtual Mac starts. Its current connection stays active until then.");
        [alert addButtonWithTitle:VIMLocalized(@"common.ok", @"OK")];VIMPresentAlert(alert,window,nil);completion(nil);
    } else [self setNetworkConnected:connected machine:machine completion:completion];
}
- (void)toggleDeviceToolbar:(id)sender {
    NSString *key=[@"VIMExpandedToolbar-" stringByAppendingString:SessionKey(self.machine)];[NSUserDefaults.standardUserDefaults setBool:![self deviceToolbarExpanded] forKey:key];[self installWindowControls:self.task.running];
}
- (void)downloadApps:(id)sender {
    NSString *version=@"";
    for(NSDictionary *entry in [VIMInstallerCatalog currentCatalogWithError:nil].supportedInstallers)
        if([entry[@"Guest"] isEqual:self.machine.guest]){version=entry[@"Version"];break;}
    NSURLComponents *URL=[NSURLComponents componentsWithString:@"https://nfzerox.github.io/virtual-mac/intel/app/index.html"];
    URL.queryItems=@[[NSURLQueryItem queryItemWithName:@"os" value:version],
        [NSURLQueryItem queryItemWithName:@"vm" value:[NSBundle.mainBundle objectForInfoDictionaryKey:@"CFBundleShortVersionString"]?:@""]];
    [NSWorkspace.sharedWorkspace openURL:URL.URL];
}
- (void)showCPUSettings:(id)sender {[VIMMachineSettings showForMachine:self.machine section:@"Hardware" category:@"CPU & Memory" window:self.window];}
- (void)showDiskSettings:(id)sender {[VIMMachineSettings showForMachine:self.machine section:@"Hardware" category:@"Hard Disk" window:self.window];}
+ (void)chooseOpticalMediaForMachine:(VIMMachine *)machine window:(NSWindow *)window {
    [self chooseImageForMachine:machine slot:NSNotFound window:window];
}
+ (void)chooseImageForMachine:(VIMMachine *)machine slot:(NSUInteger)slot window:(NSWindow *)window {
    NSArray *connected=[self connectedImagesForMachine:machine];
    if(connected.count>=VIMImageSlotCount){VIMPresentError(VIMSessionError(VIMLocalized(@"session.four-images-are-already-connected-disconnect-an-image-before-adding", @"Four images are already connected. Disconnect an image before adding another.")),window);return;}
    if(slot!=NSNotFound&&[self imageRecordForMachine:machine slot:slot]) {
        NSAlert *alert=[NSAlert new];alert.messageText=VIMLocalized(@"session.disconnect-the-current-image-first", @"Disconnect the current image first");
        alert.informativeText=VIMLocalized(@"session.eject-the-image-in-the-virtual-mac-then-choose-disconnect", @"Eject the image in the virtual Mac, then choose Disconnect before connecting a different image.");
        [alert addButtonWithTitle:VIMLocalized(@"common.ok", @"OK")];VIMPresentAlert(alert,window,nil);return;
    }
    NSOpenPanel *panel=[NSOpenPanel openPanel];// QEMU reads these as raw 2048-byte CD/DVD sectors (ISO, CDR, Toast) or
    // through its read-only UDIF driver (DMG). The container is still
    // identified from its contents, not this extension, before connecting.
    panel.allowedContentTypes=@[[UTType typeWithFilenameExtension:@"iso"],[UTType typeWithFilenameExtension:@"cdr"],
        [UTType typeWithFilenameExtension:@"toast"],[UTType typeWithFilenameExtension:@"dmg"]];
    panel.allowsMultipleSelection=slot==NSNotFound;panel.prompt=@"Connect";
    panel.message=VIMLocalized(@"vimsession.choose-an-iso-cdr-toast-or-unencrypted-dmg-image", @"Choose an ISO, CDR, Toast, or unencrypted DMG image.");
    [panel beginSheetModalForWindow:window completionHandler:^(NSModalResponse response){
        if(response!=NSModalResponseOK)return;
        NSArray<NSURL *> *URLs=panel.URLs;
        if(URLs.count>VIMImageSlotCount-[self connectedImagesForMachine:machine].count) {
            VIMPresentError(VIMSessionError(VIMLocalized(@"session.there-aren-t-enough-empty-image-drives-for-this-selection", @"There aren’t enough empty image drives for this selection. Choose fewer images or disconnect an existing image first.")),window);return;
        }
        __block void (^next)(NSUInteger);
        next=^(NSUInteger index){
            if(index>=URLs.count){next=nil;return;}
            NSUInteger target=slot;
            if(target==NSNotFound)for(target=0;target<VIMImageSlotCount;target++)if(![self imageRecordForMachine:machine slot:target])break;
            [self insertImage:URLs[index].path slot:target machine:machine completion:^(NSError *error){
                if(error){next=nil;VIMPresentError(error,window);return;}next(index+1);
            }];
        };next(0);
    }];
}
+ (NSDictionary *)imageRecordForMachine:(VIMMachine *)machine slot:(NSUInteger)slot {
    if(slot>=VIMImageSlotCount)return nil;
    VIMSession *session=sessions[SessionKey(machine)];
    if(session.task.running) {
        NSDictionary *active=slot?session.additionalMedia[@(slot)]:
            (session.insertedMediaPath.length?@{@"Path":session.insertedMediaPath,@"Format":session.insertedMediaFormat?:@"raw"}:nil);
        if(active)return active;
        NSString *saved=VIMImageSlotPath(machine.editableConfiguration,slot);
        // Even if saving a disconnect failed, keep its saved selection visible
        // and removable. It is not a mounted guest medium and needs no eject.
        return saved.length?@{@"Path":saved,@"Connected":@NO}:nil;
    }
    NSString *path=VIMImageSlotPath(machine.editableConfiguration,slot);
    return path.length?@{@"Path":path}:nil;
}
+ (NSArray<NSDictionary *> *)connectedImagesForMachine:(VIMMachine *)machine {
    NSMutableArray *images=[NSMutableArray new];
    for(NSUInteger slot=0;slot<VIMImageSlotCount;slot++) {
        NSDictionary *record=[self imageRecordForMachine:machine slot:slot];
        if(record){NSMutableDictionary *entry=[record mutableCopy];entry[@"Slot"]=@(slot);[images addObject:entry];}
    }
    return images;
}
+ (NSString *)connectedOpticalMediaForMachine:(VIMMachine *)machine {
    return [self imageRecordForMachine:machine slot:0][@"Path"]?:@"";
}
+ (void)ejectOpticalMediaForMachine:(VIMMachine *)machine window:(NSWindow *)window {
    [self ejectImageForMachine:machine slot:0 window:window];
}
+ (void)ejectImageForMachine:(VIMMachine *)machine slot:(NSUInteger)slot window:(NSWindow *)window {
    [self insertImage:@"" slot:slot machine:machine completion:^(NSError *error){
        if(!error)return;
        VIMSession *session=sessions[SessionKey(machine)];
        if(!session.task.running||session.mediaChangePending){VIMPresentError(error,window);return;}
        NSAlert *alert=[NSAlert new];alert.messageText=VIMLocalized(@"session.the-image-couldn-t-be-disconnected", @"The image couldn’t be disconnected");
        alert.informativeText=VIMLocalized(@"session.close-apps-using-the-image-and-eject-it-in-the", @"Close apps using the image and eject it in the virtual Mac’s Finder, then try again. If it still can’t be ejected, shut down the virtual Mac before disconnecting it. Forcing a mounted image to disconnect can leave macOS waiting for a disk that is no longer available.");
        [alert addButtonWithTitle:VIMLocalized(@"common.ok", @"OK")];
        VIMPresentAlert(alert,window,nil);
    }];
}
+ (void)setOpticalMedia:(NSString *)path machine:(VIMMachine *)machine window:(NSWindow *)window {
    [self insertOpticalMedia:path machine:machine completion:^(NSError *error){if(error)VIMPresentError(error,window);}];
}
+ (void)insertOpticalMedia:(NSString *)path machine:(VIMMachine *)machine completion:(void (^)(NSError *))completion {
    [self insertImage:path slot:0 machine:machine completion:completion];
}
+ (void)insertImage:(NSString *)path slot:(NSUInteger)slot machine:(VIMMachine *)machine completion:(void (^)(NSError *))completion {
    if(slot>=VIMImageSlotCount){completion(VIMSessionError(VIMLocalized(@"session.choose-an-available-image-drive", @"Choose an available image drive.")));return;}
    NSError *validation=nil;
    NSString *format=path.length?VIMOpticalImageFormat(path,&validation):nil;
    if(path.length&&!format){completion(validation);return;}
    VIMSession *session=sessions[SessionKey(machine)];
    NSString *expected=[self imageRecordForMachine:machine slot:slot][@"Path"]?:@"";
    BOOL isAutoMounted=(slot==0&&session&&session.task.running&&session.autoMountedOpticalPath.length&&[expected isEqual:session.autoMountedOpticalPath]);
    void (^save)(NSError *)=^(NSError *failure){
        NSError *error=failure;
        if(!error) {
            if(isAutoMounted) {
                session.autoMountedOpticalPath=nil;
                if(path.length) {
                    NSString *savedExpected=VIMImageSlotPath(machine.editableConfiguration,slot)?:@"";
                    [machine saveCollectionEdit:VIMImageSlotEdit(slot,savedExpected,path) error:&error];
                } else {
                    [NSNotificationCenter.defaultCenter postNotificationName:@"VIMLibraryChanged" object:nil];
                }
            } else {
                [machine saveCollectionEdit:VIMImageSlotEdit(slot,expected,path) error:&error];
            }
        }
        completion(error);
    };
    void (^apply)(NSError *)=^(NSError *error){
        if(error){completion(error);return;}
        NSString *current=[self imageRecordForMachine:machine slot:slot][@"Path"];
        if(path.length&&current.length) {
            completion([current isEqual:path]?nil:VIMSessionError(VIMLocalized(@"session.disconnect-the-current-image-before-choosing-another", @"Disconnect the current image before choosing another.")));return;
        }
        if(!session.task.running){save(nil);return;}
        [session changeRemovableMedia:path format:format slot:slot completion:save];
    };
    if(!path.length){apply(nil);return;}
    NSString *root=VIMDevelopmentSourceRoot();
    NSString *tool=root.length?[NSDictionary dictionaryWithContentsOfFile:[root stringByAppendingPathComponent:@"Build/RuntimeLocation.plist"]][@"Directory"]:
        [NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:@"Runtime/bin"];
    if(!tool.length){completion(VIMSessionError(VIMLocalized(@"session.open-the-complete-virtual-intel-mac-app-to-connect-disk", @"Open the complete ChimeraVM app to connect disk images.")));return;}
    VIMCheckOpticalImage(path,format,[tool stringByAppendingPathComponent:@"qemu-img"],apply);
}
- (void)ensureImageDevice:(NSUInteger)slot format:(NSString *)format completion:(void (^)(NSError *))completion {
    NSDictionary *config=self.machine.configuration;
    BOOL winUSB3=self.machine.windowsGuest&&VIMWindowsUsesUSB3ForConfiguration(self.machine.guest,config);
    BOOL dynamicSlot0DMG=(!slot&&self.machine.windowsGuest&&[format isEqual:@"dmg"]&&![self.imageDevices containsObject:@0]);
    if((!slot&&!dynamicSlot0DMG)||[self.imageDevices containsObject:@(slot)]){completion(nil);return;}
    BOOL windowsOptical=!dynamicSlot0DMG&&self.machine.windowsGuest&&![format isEqual:@"dmg"];
    NSString *transport=dynamicSlot0DMG?@"image-usb":[NSString stringWithFormat:@"image-usb-%lu",(unsigned long)slot];
    NSString *backend=dynamicSlot0DMG?@"removable-image":[NSString stringWithFormat:@"image-backend-%lu",(unsigned long)slot];
    NSString *usbBus=VIMImageUSBBusForConfiguration(self.machine.guest,config);
    NSUInteger firstPort=dynamicSlot0DMG?VIMImageUSBPortForConfiguration(self.machine.guest,config,0):VIMImageUSBPortForConfiguration(self.machine.guest,config,1);
    NSUInteger lastPort=dynamicSlot0DMG?(winUSB3?7:6):VIMImageUSBPortForConfiguration(self.machine.guest,config,VIMImageSlotCount-1);
    // QMP blockdev-add creates a media node, not an empty BlockBackend.
    // QEMU's fixed native drive_add command creates that removable backend;
    // no shell, user-supplied monitor text or filename is passed through HMP.
    NSString *add=[NSString stringWithFormat:@"drive_add 0 id=%@,if=none,media=%@,readonly=on",backend,windowsOptical?@"cdrom":@"disk"];
    [self.control execute:@"human-monitor-command" arguments:@{@"command-line":add} completion:^(id result,NSError *error){
        if(!error&&(![result isKindOfClass:NSString.class]||![[result stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] isEqual:@"OK"]))
            error=VIMSessionError(VIMLocalized(@"session.the-virtual-image-drive-could-not-be-created", @"The virtual image drive could not be created."));
        if(error){completion(error);return;}
        __block BOOL transportCreated=NO;
        void (^finish)(NSError *)=^(NSError *failure){
            if(!failure){[self.imageDevices addObject:@(slot)];completion(nil);return;}
            void (^releaseBackend)(void)=^{
                [self.control execute:@"human-monitor-command" arguments:@{@"command-line":[@"drive_del " stringByAppendingString:backend]} completion:^(id result,NSError *ignored){completion(failure);}];
            };
            if(transportCreated)[self.control execute:@"device_del" arguments:@{@"id":transport} completion:^(id result,NSError *ignored){releaseBackend();}];
            else releaseBackend();
        };
        __block void (^claimPort)(NSUInteger);
        claimPort=^(NSUInteger port){
          [self.control execute:@"device_add" arguments:@{@"driver":@"usb-bot",@"id":transport,@"bus":usbBus,@"port":@(port).stringValue} completion:^(id result,NSError *failure){
            // Explicit root ports avoid QEMU silently adding its USB1 hub on
            // the last free port. Only retry actual occupied-port errors.
            if(failure&&port<lastPort&&[failure.localizedDescription containsString:@"not found (in use?)"]){claimPort(port+1);return;}
            claimPort=nil;
            if(failure){finish(failure);return;}
            transportCreated=YES;
            NSDictionary *deviceArgs=windowsOptical?
                @{@"driver":@"scsi-cd",@"id":VIMImageSlotDevice(slot,format?:@"raw"),@"bus":[transport stringByAppendingString:@".0"],@"drive":backend}:
                @{@"driver":@"scsi-hd",@"id":VIMImageSlotDevice(slot,dynamicSlot0DMG?@"dmg":@"raw"),@"bus":[transport stringByAppendingString:@".0"],@"drive":backend,@"removable":@YES,@"logical_block_size":@512,@"physical_block_size":@512};
            [self.control execute:@"device_add" arguments:deviceArgs completion:^(id result,NSError *failure){
                if(failure){finish(failure);return;}
                // Hot-plugged usb-bot stays detached until its child is ready.
                [self.control execute:@"qom-set" arguments:@{@"path":[@"/machine/peripheral/" stringByAppendingString:transport],@"property":@"attached",@"value":@YES}
                    completion:^(id result,NSError *failure){finish(failure);}];
            }];
          }];
        };claimPort(firstPort);
    }];
}
- (void)changeRemovableMedia:(NSString *)path format:(NSString *)format slot:(NSUInteger)slot completion:(void (^)(NSError *))completion {
    if(self.mediaChangePending){completion(VIMSessionError(VIMLocalized(@"session.wait-for-the-current-disc-change-to-finish-then-try", @"Wait for the current disc change to finish, then try again.")));return;}
    self.mediaChangePending=YES;
    // The public/UI record may describe an unavailable saved choice. Only
    // actual live media can require a QMP eject or own a device to unplug.
    NSDictionary *previous=slot?self.additionalMedia[@(slot)]:
        (self.insertedMediaPath.length?@{@"Path":self.insertedMediaPath,@"Format":self.insertedMediaFormat?:@"raw"}:nil);
    NSString *oldPath=previous[@"Path"]?:@"",*oldFormat=previous[@"Format"];
    void (^record)(NSString *,NSString *)=^(NSString *file,NSString *kind){
        if(!slot) {
            self.insertedMediaPath=file;self.insertedMediaFormat=kind;
            uint64_t dev=0,ino=0;VIMFileIdentity(file,&dev,&ino);self.insertedMediaDev=dev;self.insertedMediaInode=ino;
        }
        else if(file.length)self.additionalMedia[@(slot)]=@{@"Path":file,@"Format":kind};
        else [self.additionalMedia removeObjectForKey:@(slot)];
    };
    void (^finish)(NSError *)=^(NSError *error){
        self.mediaChangePending=NO;
        if(error&&[error.localizedDescription.localizedLowercaseString containsString:@"locked"])
            error=[NSError errorWithDomain:@"VirtualIntelMac.Media" code:1 userInfo:@{NSLocalizedDescriptionKey:VIMLocalized(@"session.this-disc-is-in-use", @"This disc is in use"),
                NSLocalizedRecoverySuggestionErrorKey:VIMLocalized(@"session.in-the-virtual-mac-eject-the-disc-in-finder-then", @"In the virtual Mac, eject the disc in Finder, then try again. Close any apps using it first. Your image hasn’t been changed."),NSUnderlyingErrorKey:error}];
        if(error&&path.length)error=VIMFriendlyDiscImageError(path,error);
        completion(error);
    };
    void (^insert)(NSString *,NSString *,void (^)(NSError *))=^(NSString *file,NSString *kind,void (^done)(NSError *)){
        [self.control execute:@"blockdev-change-medium" arguments:@{@"id":VIMImageSlotDevice(slot,kind),@"filename":file,@"format":kind,@"read-only-mode":@"read-only"} completion:^(id result,NSError *error){done(error);}];
    };
    void (^disconnect)(void)=^{
        if(!slot||![self.imageDevices containsObject:@(slot)]){record(@"",nil);finish(nil);return;}
        [self.control execute:@"device_del" arguments:@{@"id":[NSString stringWithFormat:@"image-usb-%lu",(unsigned long)slot]} completion:^(id result,NSError *error){
            if(!error){[self.imageDevices removeObject:@(slot)];record(@"",nil);}finish(error);
        }];
    };
    if(!path.length) {
        if(!oldPath.length){disconnect();return;}
        [self.control execute:@"eject" arguments:@{@"id":VIMImageSlotDevice(slot,oldFormat)} completion:^(id result,NSError *error){
            if(error){finish(error);return;}disconnect();
        }];return;
    }
    if(oldPath.length){finish([oldPath isEqual:path]?nil:VIMSessionError(VIMLocalized(@"session.disconnect-this-drive-s-current-image-before-choosing-another", @"Disconnect this drive’s current image before choosing another.")));return;}
    [self ensureImageDevice:slot format:format completion:^(NSError *failure){
        if(failure){finish(failure);return;}
        insert(path,format,^(NSError *error){if(!error)record(path,format);finish(error);});
    }];
}
- (void)chooseOpticalMedia:(id)sender {[VIMSession chooseOpticalMediaForMachine:self.machine window:self.window];}
- (void)ejectOpticalMedia:(NSMenuItem *)sender {[VIMSession ejectImageForMachine:self.machine slot:[sender.representedObject unsignedIntegerValue] window:self.window];}
- (void)installWindowsVMwareTools:(id)sender {[VIMSession installVMwareToolsForMachine:self.machine window:self.window];}
- (void)insertXPWindowsVMwareToolsISO:(id)sender {[self installWindowsVMwareTools:sender];}
- (void)installWindowsVirtIOGPUDrivers:(id)sender {[VIMSession installVirtIOGPUDriversForMachine:self.machine window:self.window];}
+ (void)installVirtIOGPUDriversForMachine:(VIMMachine *)machine window:(nullable NSWindow *)window {
    if(!machine)return;
    NSString *pkgSub=VIMVirtIOGPUPackageSubdirForGuest(machine.guest);
    if(!pkgSub.length) {
        VIMPresentError(VIMSessionError(VIMLocalized(@"session.virtio-gpu-drivers-unsupported", @"VirtIO GPU 3D drivers are available for Windows Vista, 7, 8, 10, 11, and Server guests.")),window);
        return;
    }
    VIMSession *initialSession=sessions[SessionKey(machine)];
    NSString *arch=initialSession.windowsRuntimeArchitecture?:VIMKnownWindowsArchitecture(machine.guest,machine.configuration);
    if([arch isEqual:@"x86"]) {
        VIMPresentError(VIMSessionError(VIMLocalized(@"session.virtio-gpu-drivers-x86-unsupported", @"VirtIO GPU 3D drivers only support 64-bit Windows guests.")),window);
        return;
    }
    NSString *pkgDir=VIMVirtIOGPUPackageDirectoryForGuest(machine.guest,VIMDevelopmentSourceRoot());
    if(!pkgDir.length) {
        VIMPresentError(VIMSessionError(VIMLocalized(@"session.missing-virtio-gpu-drivers", @"Bundled VirtIO GPU 3D driver files were not found. Rebuild or reinstall the complete app.")),window);
        return;
    }
    if([VIMActiveVirtIOGPUDriverBuilds() containsObject:pkgSub])return;
    [VIMActiveVirtIOGPUDriverBuilds() addObject:pkgSub];
    BOOL initialWasRunning=initialSession&&initialSession.task.running;
    NSString *initialSlot0=[VIMSession connectedOpticalMediaForMachine:machine];
    BOOL initialWasAutoMounted=initialWasRunning&&initialSession.autoMountedOpticalPath.length&&[initialSlot0 isEqual:initialSession.autoMountedOpticalPath];
    if(initialWasRunning) {
        initialSession.guestStatus.stringValue=VIMLocalized(@"session.preparing-virtio-gpu-drivers", @"Preparing VirtIO GPU Drivers…");
    }
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
        NSError *buildError=nil;
        NSString *driverISO=VIMBuildVirtIOGPUDriverISO(pkgDir,pkgSub,nil,&buildError);
        dispatch_async(dispatch_get_main_queue(),^{
            [VIMActiveVirtIOGPUDriverBuilds() removeObject:pkgSub];
            VIMSession *session=sessions[SessionKey(machine)];
            if(!driverISO.length) {
                if(session)[session refreshGuestStatus];
                VIMPresentError(buildError?:VIMSessionError(VIMLocalized(@"session.missing-virtio-gpu-drivers", @"Bundled VirtIO GPU 3D driver files were not found. Rebuild or reinstall the complete app.")),window);
                return;
            }
            if(initialWasRunning&&(!session||session!=initialSession||!session.task.running)) {
                return;
            }
            NSString *current=[VIMSession connectedOpticalMediaForMachine:machine];
            if((session&&session.mediaChangePending)||![current isEqual:initialSlot0]) {
                if(session)[session refreshGuestStatus];
                return;
            }
            NSString *resolved=driverISO.stringByResolvingSymlinksInPath;
            BOOL samePath=current.length&&[current.stringByResolvingSymlinksInPath isEqual:resolved];
            BOOL sameBackingFile=YES;
            if(samePath&&session&&session.task.running) {
                uint64_t diskDev=0,diskIno=0;
                BOOL gotID=VIMFileIdentity(resolved,&diskDev,&diskIno);
                sameBackingFile=gotID&&session.insertedMediaDev==diskDev&&session.insertedMediaInode==diskIno;
            }
            if(samePath&&sameBackingFile) {
                if(session)[session refreshGuestStatus];
                NSAlert *alert=[NSAlert new];
                alert.messageText=VIMLocalized(@"session.install-virtio-gpu-drivers", @"Install VirtIO GPU Drivers");
                alert.informativeText=VIMLocalized(@"session.virtio-gpu-drivers-already-mounted", @"VirtIO GPU 3D driver disc is already inserted. Open the CD/DVD drive in Windows and run Install-VirtIO-GPU.cmd.");
                VIMSetAppAlertIcon(alert);
                [alert addButtonWithTitle:VIMLocalized(@"common.ok", @"OK")];
                VIMPresentAlert(alert,window,nil);
                return;
            }
            NSString *previousPath=current;
            void (^showInsertFailure)(NSError *)=^(NSError *error){
                VIMSession *active=sessions[SessionKey(machine)];
                if(!previousPath.length||samePath) {
                    if(active)[active refreshGuestStatus];
                    VIMPresentError(error,window);
                    return;
                }
                void (^finishWithRollbackError)(NSError *)=^(NSError *rbError){
                    VIMSession *rbSession=sessions[SessionKey(machine)];
                    if(rbSession)[rbSession refreshGuestStatus];
                    NSError *reported=error;
                    if(rbError) {
                        NSMutableDictionary *info=[NSMutableDictionary dictionaryWithDictionary:error.userInfo?:@{}];
                        NSString *base=info[NSLocalizedRecoverySuggestionErrorKey]?:@"";
                        NSString *note=[NSString stringWithFormat:@"Restoring the previous disc also failed: %@",rbError.localizedDescription?:@"unknown error"];
                        info[NSLocalizedRecoverySuggestionErrorKey]=base.length?[NSString stringWithFormat:@"%@ %@",base,note]:note;
                        reported=[NSError errorWithDomain:error.domain code:error.code userInfo:info];
                    }
                    VIMPresentError(reported,window);
                };
                if(initialWasAutoMounted&&active&&active.task.running&&!active.insertedMediaPath.length) {
                    NSError *prevErr=nil;
                    NSString *prevFormat=VIMOpticalImageFormat(previousPath,&prevErr)?:@"raw";
                    [active changeRemovableMedia:previousPath format:prevFormat slot:0 completion:^(NSError *rbError){
                        if(!rbError) {
                            active.autoMountedOpticalPath=previousPath;
                            [NSNotificationCenter.defaultCenter postNotificationName:@"VIMLibraryChanged" object:nil];
                        }
                        finishWithRollbackError(rbError);
                    }];
                } else {
                    [VIMSession insertOpticalMedia:previousPath machine:machine completion:finishWithRollbackError];
                }
            };
            void (^doInsert)(void)=^{
                [VIMSession insertOpticalMedia:resolved machine:machine completion:^(NSError *error){
                    VIMSession *active=sessions[SessionKey(machine)];
                    if(error) {
                        showInsertFailure(error);
                        return;
                    }
                    BOOL running=active&&active.task.running;
                    if(running) {
                        active.guestStatus.stringValue=VIMLocalized(@"session.virtio-gpu-drivers-status", @"VirtIO GPU 3D driver disc inserted. Run Install-VirtIO-GPU.cmd inside Windows.");
                    }
                    NSAlert *alert=[NSAlert new];
                    alert.messageText=VIMLocalized(@"session.install-virtio-gpu-drivers", @"Install VirtIO GPU Drivers");
                    alert.informativeText=running
                        ?VIMLocalized(@"session.virtio-gpu-drivers-mounted", @"The VirtIO GPU 3D driver disc is inserted. Open the CD/DVD drive in Windows and run Install-VirtIO-GPU.cmd to import the certificate and install the driver.")
                        :VIMLocalized(@"session.virtio-gpu-drivers-mounted-stopped", @"The VirtIO GPU 3D driver disc is attached. Start Windows, open the CD/DVD drive, and run Install-VirtIO-GPU.cmd to import the certificate and install the driver.");
                    VIMSetAppAlertIcon(alert);
                    [alert addButtonWithTitle:VIMLocalized(@"common.ok", @"OK")];
                    VIMPresentAlert(alert,window,nil);
                }];
            };
            if(current.length) {
                [VIMSession insertOpticalMedia:@"" machine:machine completion:^(NSError *ejectError){
                    if(ejectError) {
                        VIMSession *active=sessions[SessionKey(machine)];
                        if(active)[active refreshGuestStatus];
                        VIMPresentError(ejectError,window);
                        return;
                    }
                    doInsert();
                }];
            } else {
                doInsert();
            }
        });
    });
}
+ (void)installVMwareToolsForMachine:(VIMMachine *)machine window:(nullable NSWindow *)window {
    if(!machine||!VIMIsWindowsGuest(machine.guest))return;
    VIMSession *session=sessions[SessionKey(machine)];
    // XP and Vista already use dedicated, architecture-independent media.
    if(VIMIsXPWindowsGuest(machine.guest)||[machine.guest isEqual:@"vista"]) {
        [self insertToolsForMachine:machine architecture:nil window:window];return;
    }
    VIMQMPConnection *control=session.task.running?session.control:nil;
    VIMProbeWindowsArchitecture(control,^(NSString *detected){
        if(control&&(session.control!=control||!session.task.running))return;
        session.windowsRuntimeArchitecture=detected;
        NSString *arch=detected?:VIMKnownWindowsArchitecture(machine.guest,machine.configuration);
        if(arch) {
            [self insertToolsForMachine:machine architecture:arch window:window];return;
        }
        NSAlert *alert=[NSAlert new];
        alert.messageText=VIMLocalized(@"session.install-vmware-tools", @"Install VMware Tools");
        alert.informativeText=VIMLocalized(@"windows.tools.choose", @"Which version of Windows is installed?");
        [alert addButtonWithTitle:VIMLocalized(@"windows.tools.x86", @"32-bit Windows")];
        [alert addButtonWithTitle:VIMLocalized(@"windows.tools.x64", @"64-bit Windows")];
        [alert addButtonWithTitle:VIMLocalized(@"common.cancel", @"Cancel")];
        VIMPresentAlert(alert,window,^(NSModalResponse response){
            if(response!=NSAlertFirstButtonReturn&&response!=NSAlertSecondButtonReturn)return;
            NSString *selected=response==NSAlertFirstButtonReturn?@"x86":@"x64";
            session.windowsRuntimeArchitecture=selected;
            [self insertToolsForMachine:machine architecture:selected window:window];
        });
    });
}
+ (void)insertToolsForMachine:(VIMMachine *)machine architecture:(NSString *)arch window:(NSWindow *)window {
    void (^attachISO)(NSString *)=^(NSString *toolsISO){
        if(!toolsISO.length)return;
        NSString *resolved=toolsISO.stringByResolvingSymlinksInPath;
        NSString *current=[VIMSession connectedOpticalMediaForMachine:machine];
        if(current.length&&[current.stringByResolvingSymlinksInPath isEqual:resolved]) {
            NSAlert *alert=[NSAlert new];
            alert.messageText=VIMLocalized(@"session.install-vmware-tools", @"Install VMware Tools");
            alert.informativeText=[arch isEqual:@"x86"]?
                VIMLocalized(@"windows.tools.mounted", @"The 32-bit VMware Tools disc is inserted. Open the CD/DVD drive in Windows and run setup.exe."):
                VIMLocalized(@"session.vmware-tools-already-mounted", @"VMware Tools disc is already inserted. Open the CD/DVD drive in Windows and run setup.exe or setup64.exe.");
            VIMSetAppAlertIcon(alert);
            [alert addButtonWithTitle:VIMLocalized(@"common.ok", @"OK")];
            VIMPresentAlert(alert,window,nil);
            return;
        }
        void (^doInsert)(void)=^{
            [VIMSession insertOpticalMedia:resolved machine:machine completion:^(NSError *error){
                if(error){VIMPresentError(error,window);return;}
                VIMSession *session=sessions[SessionKey(machine)];
                if(session&&session.task.running) {
                    session.guestStatus.stringValue=VIMLocalized(@"session.vmware-tools-mounted", @"VMware Tools disc inserted. Run setup inside Windows to install.");
                }
            }];
        };
        if(current.length) {
            [VIMSession insertOpticalMedia:@"" machine:machine completion:^(NSError *ejectError){
                if(ejectError){VIMPresentError(ejectError,window);return;}
                doInsert();
            }];
        } else {
            doInsert();
        }
    };

    NSString *existingISO=VIMWindowsVMwareToolsISOPathForGuest(machine.guest,arch);
    if(existingISO.length) {
        attachISO(existingISO);
        return;
    }

    NSDictionary<NSString *,NSString *> *spec=VIMVMwareToolsSpecForGuest(machine.guest,arch);
    NSString *fallbackName=spec[@"filename"];
    NSString *fallbackURL=spec[@"url"];
    NSString *indexURL=spec[@"indexURL"];
    if(!fallbackName.length||!fallbackURL.length)return;
    if([VIMActiveVMwareToolsDownloads() containsObject:fallbackName])return;
    [VIMActiveVMwareToolsDownloads() addObject:fallbackName];

    void (^startDownload)(NSURL *,NSString *)=^(NSURL *dlURL,NSString *destName){
        VIMVMwareToolsDownloader *dl=[VIMVMwareToolsDownloader new];
        dl.downloadKey=fallbackName;
        dl.installerSHA256=spec[@"installerSHA256"];
        dl.destinationPath=[VIMVMwareToolsCacheDirectory() stringByAppendingPathComponent:destName];
        dl.parentWindow=window;
        dl.completion=^(NSString *isoPath,NSError *error){
            if(error){VIMPresentError(error,window);return;}
            if(isoPath.length)attachISO(isoPath);
        };
        [dl startWithURL:dlURL];
    };

    if(indexURL.length) {
        NSURL *idx=[NSURL URLWithString:indexURL];
        NSURLSessionConfiguration *cfg=[NSURLSessionConfiguration ephemeralSessionConfiguration];
        cfg.timeoutIntervalForRequest=6;
        cfg.timeoutIntervalForResource=10;
        NSURLSession *probe=[NSURLSession sessionWithConfiguration:cfg];
        [[probe dataTaskWithURL:idx completionHandler:^(NSData *data,NSURLResponse *resp,NSError *err){
            NSURL *resolvedURL=[NSURL URLWithString:fallbackURL];
            NSString *resolvedName=fallbackName;
            if(!err&&data.length) {
                NSString *html=[[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
                NSRegularExpression *re=[NSRegularExpression regularExpressionWithPattern:@"href=\"(VMware-tools-windows-[0-9][A-Za-z0-9._-]*\\.iso)\"" options:0 error:nil];
                if(html.length&&re) {
                    NSArray<NSTextCheckingResult *> *matches=[re matchesInString:html options:0 range:NSMakeRange(0,html.length)];
                    for(NSTextCheckingResult *m in matches) {
                        NSString *cand=[html substringWithRange:[m rangeAtIndex:1]];
                        if([cand rangeOfString:@"-arm-" options:NSCaseInsensitiveSearch].location==NSNotFound) {
                            NSURL *u=[NSURL URLWithString:cand relativeToURL:idx].absoluteURL;
                            if(u&&[u.scheme isEqual:@"https"]) {
                                resolvedURL=u;
                                resolvedName=cand;
                                break;
                            }
                        }
                    }
                }
            }
            [probe finishTasksAndInvalidate];
            dispatch_async(dispatch_get_main_queue(),^{startDownload(resolvedURL,resolvedName);});
        }] resume];
    } else {
        startDownload([NSURL URLWithString:fallbackURL],fallbackName);
    }
}
- (void)showSoundSettings:(id)sender {[VIMMachineSettings showForMachine:self.machine section:@"Hardware" category:@"Sound" window:self.window];}
- (void)showMicrophoneSettings:(id)sender {[VIMMachineSettings requestMicrophoneAccessFromWindow:self.window];}
- (void)showSharingSettings:(id)sender {[VIMMachineSettings showForMachine:self.machine section:@"Sharing" category:@"File Sharing" window:self.window];}
- (void)showSSHSettings:(id)sender {[VIMMachineSettings showForMachine:self.machine section:@"Options" category:@"Remote Login" window:self.window];}
- (void)showKeyboardSettings:(id)sender {[VIMMachineSettings showForMachine:self.machine section:@"Hardware" category:@"Mouse & Keyboard" window:self.window];}
- (void)takeScreenshot:(id)sender {
    NSSavePanel *panel=[NSSavePanel savePanel];panel.allowedContentTypes=@[UTTypePNG];panel.nameFieldStringValue=[self.machine.name stringByAppendingString:@".png"];
    [panel beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(response!=NSModalResponseOK)return;
        [self.displayView capturePNG:^(NSData *png){NSError *error=nil;if(!png)error=VIMSessionError(VIMLocalized(@"session.there-isn-t-a-guest-picture-to-save-yet-wake", @"There isn’t a guest picture to save yet. Wake this Mac or wait for its desktop, then try again."));else [png writeToURL:panel.URL options:NSDataWritingAtomic error:&error];if(error)VIMPresentError(error,self.window);}];
    }];
}
- (IBAction)configureMachine:(id)sender {[VIMMachineSettings showForMachine:self.machine window:self.window completion:nil];}
- (IBAction)showInstallationGuide:(id)sender {
    NSAlert *alert=[NSAlert new];
    VIMSetInstallerAlertIcon(alert,self.machine.guest);
    NSString *os=VIMOperatingSystemName(self.machine.guest);
    alert.messageText=[NSString stringWithFormat:VIMLocalized(@"ui.installing.named", @"Installing %@"),os];
    NSDictionary *setup=[NSDictionary dictionaryWithContentsOfURL:[self.machine.URL URLByAppendingPathComponent:@"State/AutomaticSetup.plist"]];
    BOOL automatic=[setup[@"Enabled"] boolValue];
    NSString *instructions=automatic?VIMLocalized(@"session.your-virtual-mac-will-install-the-operating-system-and-create", @"Your virtual Mac will install the operating system and create your account automatically. You don’t need to erase the disk or choose Reinstall."):
        [@[@"tiger",@"leopard",@"snowleopard"] containsObject:self.machine.guest]?VIMLocalized(@"session.follow-the-installer-s-onscreen-instructions-and-select-macintosh-hd", @"Follow the installer’s onscreen instructions and select Macintosh HD as the destination."):
        [NSString stringWithFormat:VIMLocalized(@"session.in-utilities-choose-reinstall-then-select-macintosh-hd-as-the", @"In %@ Utilities, choose Reinstall %@, then select Macintosh HD as the destination. Don’t select the Base System; it contains the installer."),os,os];
    alert.informativeText=[instructions stringByAppendingString:VIMLocalized(@"session.your-mac-may-restart-several-times-graphics-support-is-installed", @"\n\nYour Mac may restart several times. Graphics support is installed automatically after setup. Keep this Mac running while setup finishes. Installation may take up to 2 hours.")];
    [alert beginSheetModalForWindow:self.window completionHandler:nil];
}
- (IBAction)showSessionDetails:(id)sender {
    NSAlert *alert=[NSAlert new];alert.messageText=VIMLocalized(@"session.session-details", @"Session Details");
    VIMSetAppAlertIcon(alert);
    alert.informativeText=[NSString stringWithFormat:@"%@\n\n%@",self.status.stringValue,self.guestStatus.stringValue];
    [alert addButtonWithTitle:VIMLocalized(@"ui.done", @"Done")];[alert addButtonWithTitle:VIMLocalized(@"session.show-diagnostic-files", @"Show Diagnostic Files")];
    [alert beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse result){if(result==NSAlertSecondButtonReturn)[self showGuestDiagnostics:self];}];
}
- (IBAction)showPerformanceMonitor:(id)sender {
    (void)sender;
    self.performanceMonitor=[self.class showPerformanceMonitorForMachine:self.machine relativeToWindow:self.window];
}
- (NSDictionary<NSString *, id> *)performanceMonitorSnapshot {
    NSDictionary *cfg=self.machine.configuration?:@{};
    NSUInteger vcpus=MAX((NSUInteger)1,[cfg[@"CPUCount"] unsignedIntegerValue]);
    uint64_t memMiB=MAX(256ULL,[cfg[@"MemoryMiB"] unsignedLongLongValue]);
    NSString *aotPath=[self.machine.URL.path stringByAppendingPathComponent:
        [NSString stringWithFormat:@"State/%@-hvdbt.aot",self.machine.guest?:@"vm"]];
    NSString *prioPagesPath=[self.machine.URL.path stringByAppendingPathComponent:
        [NSString stringWithFormat:@"State/%@-priority-pages.bin",self.machine.guest?:@"vm"]];
    NSString *logPath=[self.machine.URL.path stringByAppendingPathComponent:@"State/session.log"];
    NSString *diskCfg=[cfg[@"Disk"] isKindOfClass:NSString.class]?cfg[@"Disk"]:@"";
    NSString *diskPath=diskCfg.length?
        (([cfg[@"DiskExternal"] isEqual:@YES]&&diskCfg.isAbsolutePath)?diskCfg:[self.machine.URL.path stringByAppendingPathComponent:diskCfg]):@"";
    NSString *diskFormat=[cfg[@"DiskFormat"] isKindOfClass:NSString.class]?cfg[@"DiskFormat"]:@"";
    NSDictionary *disp=self.displayView?[self.displayView livePerformanceSnapshot]:@{};
    uint32_t scalePct=self.vmwareTools.lastAppliedDisplayScalePercent?:self.lastRequestedScalePercent;
    uint64_t cpuNanos=0,footprint=0;
    BOOL sampled=self.task.running&&VIMSampleProcessTreeCPUAndFootprint(self.task.processIdentifier,&cpuNanos,&footprint);
    return @{
        @"hostTreeSampled":@(sampled),
        @"hostTreeCPUNanos":@(cpuNanos),
        @"hostTreeFootprintBytes":@(footprint),
        @"running":@(self.task.running),
        @"runState":self.lastRunState?:(self.task.running?@"running":@"stopped"),
        @"vmPaused":@(self.isPaused),
        @"pid":@(self.task.running?self.task.processIdentifier:0),
        @"vcpuCount":@(vcpus),
        @"memoryMiB":@(memMiB),
        @"guest":self.machine.guest?:@"",
        @"machineName":self.machine.name?:@"",
        @"windowsGuest":@(self.machine.windowsGuest),
        @"cpuBackend":VIMCPUBackend(cfg),
        @"x87Mode":self.effectiveX87Mode?:VIMX87Mode(cfg),
        @"aotCachePath":aotPath,
        @"priorityPagesPath":prioPagesPath,
        @"sessionLogPath":logPath,
        @"diskImagePath":diskPath,
        @"diskImageFormat":diskFormat,
        @"displayPerf":disp?:@{},
        @"displayScalePercent":@(scalePct),
        @"vmtoolsConnected":@(self.vmwareTools.connected),
        @"tcloApps":self.vmwareTools.identifiedTCLOApps?:@[],
        @"guestProcesses":self.vmwareTools.runningGuestApplications?:@[],
        @"guestAppInfoPublishTime":self.vmwareTools.guestAppInfoPublishTime?:@"",
        @"guestIPs":self.guestIPAddresses?:@[],
        @"relativeMouse":@(self.displayView.relativeMouseMode),
        @"launchedPriorityExecutables":self.launchedPriorityExecutables?:@"",
    };
}
- (void)performanceMonitorRefreshGuestProcesses {
    [self.vmwareTools refreshGuestAppInfo];
}
- (void)performanceMonitorQueryBlockStats:(void (^)(NSArray<NSDictionary *> *_Nullable stats))completion {
    if(!self.task.running||!self.control){completion(nil);return;}
    [self.control execute:@"query-blockstats" arguments:@{} completion:^(id result,NSError *error) {
        if(error||![result isKindOfClass:NSArray.class]){completion(nil);return;}
        completion((NSArray<NSDictionary *> *)result);
    }];
}
- (BOOL)isPaused {
    return [self.lastRunState isEqual:@"paused"];
}
- (IBAction)togglePause:(id)sender {
    if(self.isPaused)[self resumeMachine:sender];
    else [self pauseMachine:sender];
}
- (NSUInteger)beginPauseTransition {
    self.pauseTransitionPending=YES;
    // Submit any queued batches in order before stop on the serial QMP
    // queue. Earlier pointer and status replies cannot reopen the input gate.
    [self retirePointerSelection];
    [self updatePauseToolbarItem];
    return self.inputGeneration;
}
- (BOOL)finishPauseTransition:(NSUInteger)generation error:(NSError *)error {
    if(self.inputGeneration!=generation||!self.pauseTransitionPending)return NO;
    // Discard keys seen while blocked, still under the input guard.
    [self.displayView releasePressedKeys];
    self.pauseTransitionPending=NO;
    if(!self.task.running)return NO;
    if(error) {
        [self updatePauseToolbarItem];
        VIMPresentError(error,self.window);
        return NO;
    }
    return YES;
}
- (IBAction)pauseMachine:(id)sender {
    (void)sender;
    if(!self.task.running||!self.control||self.isPaused||self.startupCoordinationPending||self.pauseTransitionPending||self.shutdownRequested||self.forceResetRequested)return;
    // The view emits one synchronous release batch on the main thread.
    // Admit it through the normal input handler before closing that gate.
    [self.displayView releasePressedKeys];
    [self.inputCoalescer flushNow];
    NSUInteger generation=[self beginPauseTransition];
    __weak VIMSession *weakSelf=self;
    [self.control execute:@"stop" arguments:@{} completion:^(id result,NSError *error){
        (void)result;
        VIMSession *session=weakSelf;
        if(![session finishPauseTransition:generation error:error])return;
        [session applyRunState:@"paused"];
        [session.log writeData:[@"\n[ChimeraVM] QEMU state: paused (user stop)\n" dataUsingEncoding:NSUTF8StringEncoding]];
    }];
}
- (IBAction)resumeMachine:(id)sender {
    (void)sender;
    if(!self.task.running||!self.control||!self.isPaused||self.startupCoordinationPending||self.pauseTransitionPending||self.shutdownRequested||self.forceResetRequested)return;
    NSUInteger generation=[self beginPauseTransition];
    __weak VIMSession *weakSelf=self;
    [self.control execute:@"cont" arguments:@{} completion:^(id result,NSError *error){
        (void)result;
        VIMSession *session=weakSelf;
        if(![session finishPauseTransition:generation error:error])return;
        [session applyRunState:@"running"];
        [session refreshRunState];
        if(session.window.isKeyWindow) {
            [session.window makeFirstResponder:session.displayView];
            [session.displayView captureInput];
        }
        [session.displayView refreshNativeCursor];
        [session.displayView updateWindowVisibility];
        [session syncWindowsRefreshRate];
        session.lastRequestedSize=NSZeroSize;
        [session scheduleResize];
        if(session.machine.windowsGuest&&session.window.isKeyWindow) {
            [session.vmwareTools setWindowFocused:YES];
        }
        [session.log writeData:[@"\n[ChimeraVM] QEMU state: running (user cont)\n" dataUsingEncoding:NSUTF8StringEncoding]];
    }];
}
- (IBAction)startAgain:(id)sender {
    NSError *error=nil;if(![VIMSession openMachine:self.machine error:&error])VIMPresentError(error,self.window);
}
- (IBAction)showSnapshots:(id)sender {
    if(VIMSnapshotsEnabled())[VIMSnapshotWindow showForMachine:self.machine];
}
- (BOOL)windowShouldClose:(NSWindow *)sender {
    [self.displayView releaseInputCapture];
    if(self.networkStarting){[self cleanUp];return YES;}
    if(!self.task.running)return YES;
    NSAlert *alert=[NSAlert new];alert.messageText=VIMLocalized(@"session.close-this-mac-s-window", @"Close this virtual machine’s window?");
    VIMSetAppAlertIcon(alert);
    if(self.expressState.isActive) {
        alert.informativeText=VIMLocalized(@"session.express-close-window-detail", @"Windows setup is still running. Keep it running in the background or shut down to continue later from the library.");
    } else {
        alert.informativeText=self.machine.windowsGuest?[NSString stringWithFormat:VIMLocalized(@"session.keep-it-running-or-shut-down-os", @"Keep it running in the background, or shut down %@. Save your work inside %@ before shutting down. You can return to it from the library."),VIMOperatingSystemName(self.machine.guest),VIMOperatingSystemName(self.machine.guest)]:VIMLocalized(@"session.keep-it-running-in-the-background-or-shut-down-macos", @"Keep it running in the background, or shut down macOS. Save your work inside this virtual machine before shutting down. You can return to it from the library.");
    }
    [alert addButtonWithTitle:VIMLocalized(@"session.keep-running", @"Keep Running")];[alert addButtonWithTitle:VIMLocalized(@"menu.shut-down", @"Shut Down")];[alert addButtonWithTitle:VIMLocalized(@"common.cancel", @"Cancel")];
    [alert beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse result){
        if(result==NSAlertFirstButtonReturn){if(self.performancePopover.shown)[self.performancePopover close];[self captureLibraryThumbnailForced:YES];[self.window orderOut:nil];[self.displayView updateWindowVisibility];[self updateVMActivity];}
        else if(result==NSAlertSecondButtonReturn){self.closeAfterShutdown=YES;[self shutdown:self];}
    }];return NO;
}
- (IBAction)showGuestDiagnostics:(id)sender {
    [NSWorkspace.sharedWorkspace openURL:[self.machine.URL URLByAppendingPathComponent:@"State"]];
}
- (IBAction)checkGraphicsSetup:(id)sender {
    if(!self.task.running||self.preparing||self.preparationRequested||self.relaunchForGraphics)return;
    self.reconciledBoot=nil;[self refreshGuestStatus];
}
- (IBAction)finishGraphicsSetup:(id)sender {
    if(!self.task.running||self.preparing||self.preparationRequested||self.relaunchForGraphics)return;
    NSURL *journal=[self.machine.URL URLByAppendingPathComponent:@"State/GuestInstallation.plist"];
    BOOL repair=[NSFileManager.defaultManager fileExistsAtPath:journal.path];
    NSAlert *alert=[NSAlert new];alert.messageText=repair?VIMLocalized(@"session.repair-graphics-support", @"Repair graphics support?"):VIMLocalized(@"session.finish-graphics-setup", @"Finish graphics setup?");
    VIMSetInstallerAlertIcon(alert,self.machine.guest);
    alert.informativeText=repair?VIMLocalized(@"session.save-your-work-first-we-ll-check-the-previous-installation", @"Save your work first. We’ll check the previous installation, retain its recovery records, and prepare fresh graphics support for this macOS build. Keep this Mac running until repair finishes, then restart it. An unfinished or uncertain installation will not be replaced."):VIMLocalized(@"session.save-your-work-in-this-mac-first-virtual-intel-mac", @"Save your work in this Mac first. ChimeraVM will prepare and install its graphics support. This can take several minutes. Keep this Mac running until setup finishes, then shut it down and open it again.");
    [alert addButtonWithTitle:repair?VIMLocalized(@"ui.repair", @"Repair"):VIMLocalized(@"session.finish-setup", @"Finish Setup")];[alert addButtonWithTitle:VIMLocalized(@"common.cancel", @"Cancel")];
    [alert beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(response!=NSAlertFirstButtonReturn||!self.task.running)return;
        if(repair) {
            NSError *failure=nil;
            if(![VIMSession repairMachine:self.machine error:&failure])VIMPresentError(failure,self.window);
            return;
        }
        NSError *error=nil;
        if(![VIMSession installMachine:self.machine error:&error]) {
            self.guestStatus.stringValue=error.localizedDescription;
            VIMPresentError(error,self.window);
        }
    }];
}
- (void)captureLibraryThumbnailForced:(BOOL)forced {
    if(!self.machine.windowsGuest||!self.task.running||self.displayView.displaySleeping||!self.machine.URL||self.thumbnailCaptureInFlight)return;
    NSTimeInterval now=NSProcessInfo.processInfo.systemUptime;
    if(!forced&&self.lastThumbnailCaptureUptime>0&&(now-self.lastThumbnailCaptureUptime)<30.0)return;
    self.lastThumbnailCaptureUptime=now;
    self.thumbnailCaptureInFlight=YES;
    NSURL *thumbURL=VIMMachineThumbnailURL(self.machine.URL);
    __weak typeof(self) weakSelf=self;
    [self.displayView capturePNG:^(NSData *png){
        if(!png.length){typeof(self) s=weakSelf;if(s)s.thumbnailCaptureInFlight=NO;return;}
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{@autoreleasepool{
            BOOL saved=NO;
            CGImageSourceRef src=CGImageSourceCreateWithData((__bridge CFDataRef)png,NULL);
            if(src) {
                CGImageRef full=CGImageSourceCreateImageAtIndex(src,0,NULL);
                if(full) {
                    uint8_t sample[16*10*4]={0};
                    CGColorSpaceRef cs=CGColorSpaceCreateWithName(kCGColorSpaceSRGB);
                    CGContextRef ctx=CGBitmapContextCreate(sample,16,10,8,16*4,cs,(CGBitmapInfo)kCGImageAlphaPremultipliedLast|kCGBitmapByteOrder32Big);
                    if(ctx) {
                        CGContextSetInterpolationQuality(ctx,kCGInterpolationMedium);
                        CGContextDrawImage(ctx,CGRectMake(0,0,16,10),full);
                        double lum=0;
                        for(size_t i=0;i<16*10;i++){uint8_t *p=sample+i*4;lum+=0.299*p[0]+0.587*p[1]+0.114*p[2];}
                        lum/=160.0;
                        if(lum>=4.0) {
                            CGImageRef thumb=CGImageSourceCreateThumbnailAtIndex(src,0,(__bridge CFDictionaryRef)@{
                                (id)kCGImageSourceCreateThumbnailFromImageAlways:@YES,
                                (id)kCGImageSourceCreateThumbnailWithTransform:@YES,
                                (id)kCGImageSourceThumbnailMaxPixelSize:@640});
                            if(thumb) {
                                NSMutableData *jpeg=[NSMutableData data];
                                CGImageDestinationRef dest=CGImageDestinationCreateWithData((__bridge CFMutableDataRef)jpeg,CFSTR("public.jpeg"),1,NULL);
                                if(dest) {
                                    CGImageDestinationAddImage(dest,thumb,(__bridge CFDictionaryRef)@{(id)kCGImageDestinationLossyCompressionQuality:@0.82});
                                    if(CGImageDestinationFinalize(dest)) {
                                        [NSFileManager.defaultManager createDirectoryAtURL:thumbURL.URLByDeletingLastPathComponent withIntermediateDirectories:YES attributes:nil error:nil];
                                        saved=[jpeg writeToURL:thumbURL atomically:YES];
                                    }
                                    CFRelease(dest);
                                }
                                CGImageRelease(thumb);
                            }
                        }
                        CGContextRelease(ctx);
                    }
                    if(cs)CGColorSpaceRelease(cs);
                    CGImageRelease(full);
                }
                CFRelease(src);
            }
            dispatch_async(dispatch_get_main_queue(),^{
                typeof(self) s=weakSelf;if(s)s.thumbnailCaptureInFlight=NO;
                if(saved)[NSNotificationCenter.defaultCenter postNotificationName:@"VIMMachineThumbnailUpdated" object:thumbURL];
            });
        }});
    }];
}
- (void)shutdown:(id)sender {
    if(!self.task.running||self.shutdownRequested||self.preparing||self.startupCoordinationPending)return;
    [self captureLibraryThumbnailForced:YES];
    self.relaunchForGraphics=NO;
    self.forceResetRequested=NO;self.shutdownRequested=YES;self.shutdownButton.enabled=NO;[self.displayView releasePressedKeys];
    self.guestStatus.stringValue=self.machine.windowsGuest?[NSString stringWithFormat:VIMLocalized(@"session.asking-os-to-shut-down", @"Asking %@ to shut down…"),VIMOperatingSystemName(self.machine.guest)]:VIMLocalized(@"session.asking-macos-to-shut-down", @"Asking macOS to shut down…");
    void (^request)(void)=^{
        if(self.machine.windowsGuest) {
            void (^sendACPI)(void)=^{
                [self.control execute:@"system_powerdown" arguments:@{} completion:^(id result,NSError *error){
                    if(!self.task.running)return;
                    if(error) {
                        self.shutdownRequested=NO;self.shutdownButton.enabled=YES;
                        self.guestStatus.stringValue=VIMLocalized(@"session.windows-shutdown-failed", @"The shutdown request couldn’t be sent. Choose Shut Down inside Windows, or use Force Stop.");
                        self.guestStatus.toolTip=error.localizedDescription;
                        [self.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] ACPI shutdown failed: %@\n",error.localizedDescription] dataUsingEncoding:NSUTF8StringEncoding]];
                        return;
                    }
                    self.guestStatus.stringValue=[NSString stringWithFormat:VIMLocalized(@"session.is-shutting-down", @"%@ is shutting down…"),VIMOperatingSystemName(self.machine.guest)];
                }];
            };
            if(self.windowsAgent.isConnected) {
                [self.windowsAgent requestShutdownWithCompletion:^(NSError *agentErr){
                    if(!self.task.running)return;
                    if(agentErr){sendACPI();return;}
                    self.guestStatus.stringValue=[NSString stringWithFormat:VIMLocalized(@"session.is-shutting-down", @"%@ is shutting down…"),VIMOperatingSystemName(self.machine.guest)];
                }];
            } else {
                sendACPI();
            }
            return;
        }
        [self.guestAgent connectWithCompletion:^(NSError *connectionError){
        if(!self.task.running)return;
        if(connectionError) {
            self.shutdownRequested=NO;self.shutdownButton.enabled=YES;
            // The agent can disappear before QMP reports guest shutdown. A
            // transport error is not proof that tools are missing, and a
            // modal alert here can outlive an otherwise successful shutdown.
            self.guestStatus.stringValue=VIMLocalized(@"session.the-shutdown-request-couldn-t-be-confirmed-this-mac-may", @"The shutdown request couldn’t be confirmed. This Mac may already be shutting down. If it stays on, choose Shut Down inside the virtual machine, or use Force Stop.");
            self.guestStatus.toolTip=connectionError.localizedDescription;
            [self.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] Shutdown connection: %@\n",connectionError.localizedDescription] dataUsingEncoding:NSUTF8StringEncoding]];
            return;
        }
        [self.guestAgent requestShutdownWithCompletion:^(NSError *error){
            if(!self.task.running)return;
            // Do not send a second shutdown or an ACPI sleep request after an
            // ambiguous agent disconnect. The task's exit is the completion.
            self.guestStatus.stringValue=error?VIMLocalized(@"session.shutdown-has-not-been-confirmed-wait-for-your-virtual-mac", @"Shutdown has not been confirmed. Wait for your virtual machine to finish, or use Force Stop if it is unresponsive."):[NSString stringWithFormat:VIMLocalized(@"session.is-shutting-down", @"%@ is shutting down…"),VIMOperatingSystemName(self.machine.guest)];
        }];
    }];};
    if([self.lastRunState isEqual:@"paused"]||[self.lastRunState isEqual:@"suspended"]) {
        [self.control execute:[self.lastRunState isEqual:@"paused"]?@"cont":@"system_wakeup" arguments:@{} completion:^(id result,NSError *error){
            if(error){self.shutdownRequested=NO;self.shutdownButton.enabled=YES;VIMPresentError(error,self.window);return;}
            request();
        }];
    } else request();
}
- (void)forceStop:(id)sender {
    if(!self.task.running)return;
    void (^stop)(void)=^{
        if(!self.task.running)return;
        [self captureLibraryThumbnailForced:YES];
        self.forceResetRequested=NO;self.relaunchForGraphics=NO;self.relaunchForGuestReboot=NO;self.shutdownRequested=YES;VIMForceTerminateTask(self.task);
    };
    if(VIMSkipsDevelopmentPowerConfirmation()){stop();return;}
    NSAlert *alert=[NSAlert new];alert.messageText=VIMLocalized(@"session.force-stop-this-mac", @"Force stop this virtual machine?");
    VIMSetAppAlertIcon(alert);
    alert.informativeText=VIMLocalized(@"session.unsaved-work-will-be-lost-try-shut-down-first", @"Unsaved work will be lost. Try Shut Down first.");
    [alert addButtonWithTitle:VIMLocalized(@"common.cancel", @"Cancel")];[alert addButtonWithTitle:VIMLocalized(@"session.force-stop-2", @"Force Stop")];
    [alert beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse result){
        if(result==NSAlertSecondButtonReturn)stop();
    }];
}
- (BOOL)supportsRelativeMouse {
    return self.machine.windowsGuest||self.machine.preMetalGuest;
}
// Movement is routed by event type, but QEMU delivers button presses to
// whichever pointing device is current (last activated by guest USB PnP).
// Select the device matching the current mode (preferring USB HID Mouse over
// PS/2 Mouse on -machine pc in relative mode, and USB HID Tablet in absolute).
- (void)selectPointerDeviceWithCompletion:(void (^)(void))completion {
    if(![self supportsRelativeMouse]||!self.task.running){if(completion)completion();return;}
    BOOL wantAbsolute=!self.displayView.relativeMouseMode;
    NSUInteger generation=self.inputGeneration;
    __weak VIMSession *weakSelf=self;
    [self.control execute:@"query-mice" arguments:@{} completion:^(id result,NSError *error){
        VIMSession *session=weakSelf;
        if(!session||!session.task.running||generation!=session.inputGeneration){if(completion)completion();return;}
        if(error||![result isKindOfClass:NSArray.class]){if(completion)completion();return;}
        NSDictionary *chosen=nil;
        for(NSDictionary *mouse in result) {
            if([mouse[@"absolute"] boolValue]!=wantAbsolute)continue;
            if(!wantAbsolute&&[mouse[@"name"] isEqual:@"QEMU HID Mouse"]){chosen=mouse;break;}
            if(wantAbsolute&&[mouse[@"name"] isEqual:@"QEMU HID Tablet"]){chosen=mouse;break;}
            if(!chosen)chosen=mouse;
        }
        if(!chosen||[chosen[@"current"] boolValue]){if(completion)completion();return;}
        NSString *command=[NSString stringWithFormat:@"mouse_set %d",[chosen[@"index"] intValue]];
        [session.control execute:@"human-monitor-command" arguments:@{@"command-line":command} completion:^(id ignored,NSError *unused){
            if(completion&&weakSelf.task.running&&generation==weakSelf.inputGeneration)completion();
        }];
    }];
}
- (void)selectPointerDevice {
    [self selectPointerDeviceWithCompletion:nil];
}
- (void)toggleRelativeMouse:(id)sender {
    if(![self supportsRelativeMouse])return;
    self.displayView.relativeMouseMode=!self.displayView.relativeMouseMode;
}
- (void)stopSwtpmTask {
    NSTask *swtpm=self.swtpmTask;
    self.swtpmTask=nil;
    NSString *sockPath=self.swtpmSocketPath;
    self.swtpmSocketPath=nil;
    self.tpmDeviceAttached=NO;
    if(swtpm) {
        NSDate *graceDeadline=[NSDate dateWithTimeIntervalSinceNow:0.5];
        while(swtpm.isRunning&&[graceDeadline timeIntervalSinceNow]>0)usleep(10000);
        if(swtpm.isRunning) {
            [swtpm terminate];
            NSDate *termDeadline=[NSDate dateWithTimeIntervalSinceNow:1.0];
            while(swtpm.isRunning&&[termDeadline timeIntervalSinceNow]>0)usleep(10000);
        }
        if(swtpm.isRunning) {
            pid_t pid=swtpm.processIdentifier;
            if(pid>0)kill(pid,SIGKILL);
            NSDate *killDeadline=[NSDate dateWithTimeIntervalSinceNow:0.5];
            while(swtpm.isRunning&&[killDeadline timeIntervalSinceNow]>0)usleep(10000);
        }
    }
    if(sockPath.length)unlink(sockPath.fileSystemRepresentation);
}
- (NSError *)cleanUp {
    self.previewSetupNotice=NO;
    [self dismissSetupNotice];
    [self dismissAllWindowsBanners];
    [self stopBootMenuKeyInjection];
    [self.clockSyncTimer invalidate];self.clockSyncTimer=nil;
    [self.windowsSharesRetryTimer invalidate];self.windowsSharesRetryTimer=nil;
    [self.virtioFsFallbackTimer invalidate];self.virtioFsFallbackTimer=nil;
    self.virtioFsFallbackActive=NO;self.virtioFsDeviceAttached=NO;self.virtioFsSharesGeneration=0;
    self.launchedWindowsVRAMMiB=0;
    self.windowsKB4474419BannerDismissed=NO;self.windowsUpdatesInstallInFlight=NO;
    self.pendingGuestToolsVirtioFsAutoMountTriggered=NO;
    [self.windowsUpdatesDownloadHandle cancel];self.windowsUpdatesDownloadHandle=nil;
    if(self.ephemeralUpdatesISOPath.length)[NSFileManager.defaultManager removeItemAtPath:self.ephemeralUpdatesISOPath error:nil];
    self.ephemeralUpdatesISOPath=nil;self.ephemeralUpdatesSlot=NSNotFound;
    self.windowsSharesRetryCount=0;self.windowsSharesLastError=nil;
    [self.windowsGuestToolsPromptTimer invalidate];self.windowsGuestToolsPromptTimer=nil;
    self.windowsGuestToolsBannerDismissed=NO;
    self.expressSetupISOAttached=NO;
    self.expressFloppyAttached=NO;
    self.expressInstallCleanupInFlight=NO;
    self.expressInstallCleanupDone=NO;
    [self.expressInstallCleanupTimer invalidate];self.expressInstallCleanupTimer=nil;
    [self.expressTickTimer invalidate];self.expressTickTimer=nil;
    [self stopExpressOVMFCDKeyInjection];
    [self.expressLogonCompleteGraceTimer invalidate];self.expressLogonCompleteGraceTimer=nil;
    self.expressEarlyMediaPurgeInFlight=NO;
    self.expressPendingRebootScrim=NO;
    self.expressArchProbeInFlight=NO;
    self.expressBlockStatsInFlight=NO;
    self.guestToolsISOMountedThisBoot=NO;
    self.windowsInstallerWasRunning=NO;
    self.lastPersistedGuestToolsSnapshot=nil;
    self.windowsInstallerEjectPrompted=NO;
    self.windowsAgentWasConnected=NO;
    self.hadKeyFocusForClipboard=NO;self.lastFocusLostUptime=0;
    self.windowsDPISyncInFlight=NO;self.lastRequestedWindowsDPI=0;
    self.windowsTLSFixInFlight=NO;self.windowsTLSFixAttempted=NO;
    self.launchedWindowsGPU=nil;self.launchedWindowsFirmware=nil;self.launchedNeptuneBackend=nil;self.launchedCPUBackend=nil;
    self.preservingPersistedAutoFitTarget=NO;
    [self.agentTransferHUDHideTimer invalidate];self.agentTransferHUDHideTimer=nil;
    self.agentTransferHUDGeneration++;
    [self.agentTransferHUD removeFromSuperview];self.agentTransferHUD=nil;
    for(NSString *dropID in [self.activeFileDrops.allKeys copy]) {
        NSMutableDictionary *drop=self.activeFileDrops[dropID];
        if([drop[@"isWebDAV"] boolValue])[self.sharedFolderServer revokeDropToken:dropID];
    }
    [self.activeFileDrops removeAllObjects];
    void (^waitingCompletion)(NSError *)=self.pendingHostConnectionCompletion;
    self.pendingHostConnectionURL=nil;self.pendingHostConnectionCompletion=nil;
    if(waitingCompletion)waitingCompletion(VIMSessionError(VIMLocalized(@"session.the-virtual-mac-stopped-before-the-connection-could-open-start", @"The virtual Mac stopped before the connection could open. Start it and try again.")));
    [self.controlRetryTimer invalidate];self.controlRetryTimer=nil;
    self.bootPolicyPending=NO;self.bootPolicyCheckedBoot=nil;self.mojaveAppPolicyBoot=nil;
    self.networkStarting=NO;[self.networkClient stop];self.networkClient=nil;self.guestIPAddresses=nil;
    [self.usbClient stop];self.usbClient=nil;self.usbOperationPending=NO;self.startupCoordinationPending=NO;self.usbAttached=nil;self.usbAttachedDevices=nil;self.pendingBootUSBAttachments=nil;self.preservedUSBDevices=nil;
    [self.smbService stop];self.smbService=nil;
    [self.sharedFolderServer stop];self.sharedFolderServer=nil;
    self.windowsAgent.devRpcAllowed=NO;
    [self.windowsAgent stop];self.windowsAgent=nil;
    self.windowsSharesSyncPending=NO;self.windowsSharesSyncInFlight=NO;
    [self finishPendingSharesSyncCompletionsWithOK:NO error:@"VM stopped"];
    self.windowsToolsUpdateChecked=NO;
    self.windowsToolsCheckedVersion=nil;self.windowsToolsUpdateAlertedSignature=nil;
    [self.clipboard stop];self.clipboard=nil;self.clipboardPending=NO;self.clipboardConfiguredBoot=nil;
    [self.powerBridge stop];self.powerBridge=nil;self.powerConfiguredBoot=nil;self.powerRetryAfter=nil;
    self.sleepActivity=nil;
    self.guestComputeActive=NO;
    [self.performanceMonitor noteSessionStateChanged];
    [self.vmActivityLock lock];
    if(self.vmActivity){id token=self.vmActivity;self.vmActivity=nil;[NSProcessInfo.processInfo endActivity:token];}
    [self.vmActivityLock unlock];
    self.displaySelectedBoot=nil;self.displaySelectionRetryAfter=nil;self.displayPolicyRestartRequired=NO;
    self.hostAssemblyDisplayBootstrap=NO;
    [self.handoffTimer invalidate];self.handoffTimer=nil;
    [self.guestTimer invalidate];self.guestTimer=nil;[self.guestAgent close];
    [self.statusTimer invalidate];self.statusTimer=nil;
    [self.resizeTimer invalidate];self.resizeTimer=nil;
    [self.performanceTimer invalidate];self.performanceTimer=nil;
    self.perfLastCPUNanos=0;self.perfLastSampleTime=0;self.perfLastCPUPct=-1.0;
    [self.thumbnailTimer invalidate];self.thumbnailTimer=nil;
    if(self.performancePopover.shown)[self.performancePopover close];
    self.displayView.fileDropHandler=nil;
    self.displayView.framePresentedObserver=nil;
    self.displayView.guestPixelSizeChanged=nil;
    [self.vmwareTools stop];self.vmwareTools=nil;
    [self.precisionTouchpad stop];self.precisionTouchpad=nil;
    [self removeFileTransferHUD];
    if(self.screenParamsObserver){[NSNotificationCenter.defaultCenter removeObserver:self.screenParamsObserver];self.screenParamsObserver=nil;}
    if(self.windowScreenObserver){[NSNotificationCenter.defaultCenter removeObserver:self.windowScreenObserver];self.windowScreenObserver=nil;}
    self.inputGeneration++;
    self.inputWaitingForPointer=nil;
    [self.inputCoalescer reset];self.inputCoalescer=nil;
    self.lastRunState=nil;self.effectiveX87Mode=nil;self.pauseTransitionPending=NO;self.statusPending=NO;self.runStateQueryFailed=NO;
    self.pointerDeviceSynced=NO;
    self.displayView.inputHandler=nil;
    self.displayView.relativeMouseModeObserver=nil;
    self.displayView.vsyncTickHandler=nil;
    self.displayView.windowVisibilityChanged=nil;
    self.displayView.mouseFocusChanged=nil;
    self.displayView.clipboardPasteRequested=nil;
    self.displayView.precisionTouchpadScrollHandler=nil;
    self.displayView.precisionTouchpadGestureHandler=nil;
    self.displayView.precisionTouchpadSuppressRightClickHandler=nil;
    self.displayView.precisionTouchpadCancelHandler=nil;
    self.displayView.dragEnteredHandler=nil;
    self.displayView.dragUpdatedHandler=nil;
    self.displayView.dragExitedHandler=nil;
    self.displayView.dragDropHandler=nil;
    self.displayConnection.computeStateHandler=nil;
    [self.displayConnection stop];[self.displayView discardFrameStorage];
    [self.control close];[self.log closeFile];self.log=nil;
    self.autoMountedOpticalPath=nil;
    self.insertedMediaDev=0;
    self.insertedMediaInode=0;
    [self stopSwtpmTask];
    if(self.debugSessionID.length) {
        [VIMDebugServer.sharedServer removeSessionSnapshotForIdentifier:self.debugSessionID];
        self.debugSessionID=nil;
    }
    self.debugQMPPath=nil;self.debugQGAPath=nil;self.debugLaunchEnvironment=nil;
    if(self.runtimeDirectory) {
        unlink([self.runtimeDirectory stringByAppendingPathComponent:@"control"].fileSystemRepresentation);
        unlink([self.runtimeDirectory stringByAppendingPathComponent:@"debug-qmp.sock"].fileSystemRepresentation);
        unlink([self.runtimeDirectory stringByAppendingPathComponent:@"guest-agent"].fileSystemRepresentation);
        unlink([self.runtimeDirectory stringByAppendingPathComponent:@"recovery-agent"].fileSystemRepresentation);
        unlink([self.runtimeDirectory stringByAppendingPathComponent:@"swtpm.sock"].fileSystemRepresentation);
        unlink([self.runtimeDirectory stringByAppendingPathComponent:@"ptp.sock"].fileSystemRepresentation);
        unlink([self.runtimeDirectory stringByAppendingPathComponent:@"swtpm.log"].fileSystemRepresentation);
        unlink([self.runtimeDirectory stringByAppendingPathComponent:@"display-surface-endpoint.plist"].fileSystemRepresentation);
        unlink([self.runtimeDirectory stringByAppendingPathComponent:@"win-agent"].fileSystemRepresentation);
        unlink([self.runtimeDirectory stringByAppendingPathComponent:@"boot-menu-key"].fileSystemRepresentation);
        [NSFileManager.defaultManager removeItemAtPath:[self.runtimeDirectory stringByAppendingPathComponent:@"drops"] error:nil];
        unlink([self.runtimeDirectory stringByAppendingPathComponent:@"virtiofs-shares.json"].fileSystemRepresentation);
        rmdir(self.runtimeDirectory.fileSystemRepresentation);
    }
    // Only called before launch or after NSTask reports termination.
    if(self.machineLock>=0){close(self.machineLock);self.machineLock=-1;}
    if(self.completionGuestReport&&!self.task.running) {
        NSError *error=nil;
        BOOL finished=self.machine.preMetalGuest?[self.machine retryInstallerCleanup:&error]:
            [self.machine finishInstallationWithGuestReport:self.completionGuestReport error:&error];
        self.guestStatus.stringValue=finished?VIMLocalized(@"session.installation-complete-installer-media-removed", @"Installation complete — installer media removed"):
            [NSString stringWithFormat:VIMLocalized(@"session.installer-cleanup-pending", @"Installer cleanup pending: %@"),error.localizedDescription];
        self.completionGuestReport=nil;
    }
    NSError *publicationError=nil;
    if(self.machine&&!self.task.running) {
        NSError *error=nil;
        if(![self.machine retryInstallerCleanup:&error])self.guestStatus.stringValue=error.localizedDescription;
        if(![self.machine applyPendingChanges:&publicationError]&&!publicationError.userInfo[@"RetryMachine"])
            self.guestStatus.stringValue=publicationError.localizedDescription;
        self.window.title=self.machine.name;
    }
    return publicationError;
}
- (void)windowDidBecomeKey:(NSNotification *)notification {
    self.hadKeyFocusForClipboard=YES;
    if(self.window.styleMask&NSWindowStyleMaskFullScreen)[self applyFullScreenMenuBarPreference];
    if(self.task.running&&!self.isPaused&&!self.pauseTransitionPending)
        [self.displayView syncCapsLockIfNeededWithFlags:NSEvent.modifierFlags];
    [self.displayView updateWindowVisibility];
    [self updateVMActivity];
    if(self.machine.windowsGuest&&self.task.running) {
        [self.vmwareTools setWindowFocused:YES];
        [self.vmwareTools syncHostClipboardIfNeeded];
    }
}
- (void)windowDidResignKey:(NSNotification *)notification {
    if(self.machine.windowsGuest&&self.task.running&&self.clipboardSharingEnabled) {
        self.lastFocusLostUptime=NSProcessInfo.processInfo.systemUptime;
        [self.windowsAgent noteFocusLost];
    }
    self.hadKeyFocusForClipboard=NO;
    [self.displayView releasePressedKeys];
    [self.displayView updateWindowVisibility];
    [self updateVMActivity];
    if(self.machine.windowsGuest&&self.task.running) {
        [self.vmwareTools requestGuestClipboard];
        [self.vmwareTools setWindowFocused:NO];
    }
}
- (void)windowDidBecomeMain:(NSNotification *)notification { [self.displayView updateWindowVisibility];[self updateVMActivity]; }
- (void)windowDidResignMain:(NSNotification *)notification { [self captureLibraryThumbnailForced:NO];[self.displayView updateWindowVisibility];[self updateVMActivity]; }
- (void)windowWillClose:(NSNotification *)notification {
    (void)notification;
    if(self.performancePopover.shown)[self.performancePopover close];
}
- (void)windowDidMiniaturize:(NSNotification *)notification {
    if(self.performancePopover.shown)[self.performancePopover close];
    [self.displayView updateWindowVisibility];
    [self updateVMActivity];
}
- (void)windowDidDeminiaturize:(NSNotification *)notification { [self.displayView updateWindowVisibility];[self updateVMActivity]; }
- (void)windowDidChangeOcclusionState:(NSNotification *)notification { [self.displayView updateWindowVisibility];[self.displayView refreshNativeCursor];[self updateVMActivity]; }
- (void)windowDidResize:(NSNotification *)notification {
    if(self.suppressBannerResize)return;
    self.preservingPersistedAutoFitTarget=NO;
    if(self.machine.windowsGuest&&self.window.inLiveResize) {
        if(!self.resizeArmed||self.displayModePending||self.hostAssemblyDisplayBootstrap||!self.dynamicResolutionEnabled)return;
        CFTimeInterval now=CACurrentMediaTime();
        if(now-self.lastLiveResizeSentAt>=0.12) {
            self.lastLiveResizeSentAt=now;
            [self.resizeTimer invalidate];
            self.resizeTimer=nil;
            CGFloat factor=self.windowsEffectiveBackingScale;
            NSSize pixels=[self windowsRequestedPixelSizeForFactor:factor];
            [self requestWindowsResolution:pixels];
            return;
        }
        [self scheduleResizeWithDelay:0.12];
        return;
    }
    [self scheduleResize];
}
- (void)windowDidChangeBackingProperties:(NSNotification *)notification {
    [self scheduleResize];
    if(self.machine.windowsGuest)[self syncWindowsGuestDPIIfNeeded];
}
- (void)windowDidChangeScreen:(NSNotification *)notification {
    [self syncWindowsRefreshRate];
    [self.displayView updateWindowVisibility];
    [self scheduleResize];
    if(self.machine.windowsGuest)[self syncWindowsGuestDPIIfNeeded];
}
- (void)windowDidEndLiveResize:(NSNotification *)notification {
    self.lastLiveResizeSentAt=0;self.preservingPersistedAutoFitTarget=NO;
    [self scheduleResize];
}
+ (void)fullScreenMenuBarPreferenceChanged {
    for(VIMSession *session in sessions.allValues)
        [session applyFullScreenMenuBarPreference];
}
- (NSApplicationPresentationOptions)fullScreenPresentationOptionsFrom:(NSApplicationPresentationOptions)options {
    NSApplicationPresentationOptions base=options|NSApplicationPresentationFullScreen;
    if(!(base&(NSApplicationPresentationHideDock|NSApplicationPresentationAutoHideDock)))
        base|=NSApplicationPresentationAutoHideDock;
    if([NSUserDefaults.standardUserDefaults boolForKey:@"VIMHideMenuBarInFullScreen"]) {
        return (base&~(NSApplicationPresentationAutoHideMenuBar|NSApplicationPresentationAutoHideToolbar))
            |NSApplicationPresentationHideMenuBar;
    }
    return (base&~NSApplicationPresentationHideMenuBar)|NSApplicationPresentationAutoHideToolbar|NSApplicationPresentationAutoHideMenuBar;
}
- (void)applyFullScreenMenuBarPreference {
    BOOL fullScreen=(self.window.styleMask&NSWindowStyleMaskFullScreen)!=0;
    if(!fullScreen)return;
    BOOL hideMenuBar=[NSUserDefaults.standardUserDefaults boolForKey:@"VIMHideMenuBarInFullScreen"];
    if(hideMenuBar) {
        if(self.window.toolbar.visible){self.restoreToolbarAfterFullScreen=YES;self.window.toolbar.visible=NO;}
    } else if(self.restoreToolbarAfterFullScreen) {
        self.window.toolbar.visible=YES;self.restoreToolbarAfterFullScreen=NO;
    }
    if(self.window.isKeyWindow||self.window.isMainWindow) {
        @try { NSApp.presentationOptions=[self fullScreenPresentationOptionsFrom:NSApp.presentationOptions]; }
        @catch(NSException *ignored) {}
    }
}
- (void)windowWillEnterFullScreen:(NSNotification *)notification {
    if([NSUserDefaults.standardUserDefaults boolForKey:@"VIMHideMenuBarInFullScreen"]&&self.window.toolbar.visible) {
        self.restoreToolbarAfterFullScreen=YES;self.window.toolbar.visible=NO;
    }
}
- (void)windowDidEnterFullScreen:(NSNotification *)notification {
    [self applyFullScreenMenuBarPreference];
    dispatch_async(dispatch_get_main_queue(),^{ [self applyFullScreenMenuBarPreference]; });
}
- (void)windowDidExitFullScreen:(NSNotification *)notification {
    if(self.restoreToolbarAfterFullScreen) {
        self.window.toolbar.visible=YES;self.restoreToolbarAfterFullScreen=NO;
    }
}
- (NSApplicationPresentationOptions)window:(NSWindow *)window willUseFullScreenPresentationOptions:(NSApplicationPresentationOptions)options {
    return [self fullScreenPresentationOptionsFrom:options];
}
- (IBAction)closePerformanceHUD:(id)sender {
    (void)sender;
    if(self.performancePopover.shown)[self.performancePopover close];
}
- (void)updatePerformancePinButtonAppearance {
    if(!self.perfPinButton)return;
    BOOL pinned=self.performancePopoverPinned;
    NSString *tip=pinned
        ?VIMLocalized(@"session.perf.unpin", @"Unpin Performance Monitor")
        :VIMLocalized(@"session.perf.pin", @"Keep Performance Monitor Open");
    NSImage *sym=[NSImage imageWithSystemSymbolName:pinned?@"pin.fill":@"pin" accessibilityDescription:tip];
    NSImageSymbolConfiguration *cfg=[NSImageSymbolConfiguration configurationWithPointSize:12.0 weight:NSFontWeightMedium];
    self.perfPinButton.image=[sym imageWithSymbolConfiguration:cfg]?:sym;
    self.perfPinButton.contentTintColor=pinned?NSColor.controlAccentColor:NSColor.secondaryLabelColor;
    self.perfPinButton.toolTip=tip;
    [self.perfPinButton setAccessibilityLabel:tip];
    if(self.performancePopover) {
        self.performancePopover.behavior=pinned?NSPopoverBehaviorApplicationDefined:NSPopoverBehaviorSemitransient;
    }
}
- (IBAction)togglePerformanceHUDPin:(id)sender {
    (void)sender;
    self.performancePopoverPinned=!self.performancePopoverPinned;
    [self updatePerformancePinButtonAppearance];
}
- (nullable NSToolbarItem *)visibleToolbarItemWithIdentifier:(NSToolbarItemIdentifier)identifier {
    if(!identifier.length||!self.window.toolbar.visible)return nil;
    NSArray<NSToolbarItem *> *visible=self.window.toolbar.visibleItems;
    for(NSToolbarItem *item in visible) {
        if([item.itemIdentifier isEqualToString:identifier])return item;
        if([item isKindOfClass:NSToolbarItemGroup.class]) {
            for(NSToolbarItem *sub in ((NSToolbarItemGroup *)item).subitems) {
                if([sub.itemIdentifier isEqualToString:identifier])return sub;
            }
        }
    }
    return nil;
}
- (nullable VIMDeviceToolbarControl *)visibleDeviceToolbarControl {
    if(!self.window.toolbar.visible)return nil;
    for(NSToolbarItem *item in self.window.toolbar.visibleItems) {
        if([item.view isKindOfClass:VIMDeviceToolbarControl.class]) {
            return (VIMDeviceToolbarControl *)item.view;
        }
    }
    return nil;
}
- (VIMHUDCardView *)makePerformanceKPICardWithTitle:(NSString *)caption
                                          valueLabel:(NSTextField * _Nonnull * _Nonnull)outValue
                                            subLabel:(NSTextField * _Nonnull * _Nonnull)outSub {
    VIMHUDCardView *card=[[VIMHUDCardView alloc] initWithFrame:NSMakeRect(0,0,126,60)];
    card.translatesAutoresizingMaskIntoConstraints=NO;

    NSTextField *cap=[NSTextField labelWithString:caption?:@""];
    cap.font=[NSFont systemFontOfSize:10.5 weight:NSFontWeightMedium];
    cap.textColor=NSColor.secondaryLabelColor;
    cap.lineBreakMode=NSLineBreakByTruncatingTail;
    cap.usesSingleLineMode=YES;

    NSTextField *val=[NSTextField labelWithString:@"—"];
    val.font=[NSFont monospacedDigitSystemFontOfSize:15.5 weight:NSFontWeightSemibold];
    val.textColor=NSColor.labelColor;
    val.lineBreakMode=NSLineBreakByTruncatingTail;
    val.usesSingleLineMode=YES;

    NSTextField *sub=[NSTextField labelWithString:@"—"];
    sub.font=[NSFont monospacedDigitSystemFontOfSize:9.5 weight:NSFontWeightRegular];
    sub.textColor=NSColor.secondaryLabelColor;
    sub.lineBreakMode=NSLineBreakByTruncatingTail;
    sub.usesSingleLineMode=NO;
    sub.maximumNumberOfLines=2;

    NSStackView *inner=[NSStackView stackViewWithViews:@[cap,val,sub]];
    inner.orientation=NSUserInterfaceLayoutOrientationVertical;
    inner.alignment=NSLayoutAttributeLeading;
    inner.spacing=2;
    inner.translatesAutoresizingMaskIntoConstraints=NO;
    [card addSubview:inner];
    [NSLayoutConstraint activateConstraints:@[
        [inner.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:8],
        [inner.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-8],
        [inner.topAnchor constraintEqualToAnchor:card.topAnchor constant:7],
        [inner.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-7],
        [cap.widthAnchor constraintLessThanOrEqualToAnchor:inner.widthAnchor],
        [val.widthAnchor constraintLessThanOrEqualToAnchor:inner.widthAnchor],
        [sub.widthAnchor constraintLessThanOrEqualToAnchor:inner.widthAnchor],
    ]];
    *outValue=val;
    *outSub=sub;
    return card;
}
- (IBAction)togglePerformanceHUD:(id)sender {
    (void)sender;
    if(!VIMPerformanceHUDEnabled())return;
    if(self.performancePopover.shown) {
        [self.performancePopover close];
        return;
    }
    if(!self.performancePopover) {
        const CGFloat popoverWidth=352.0;
        const CGFloat innerWidth=popoverWidth-28.0; // 324 pt
        const CGFloat keyColWidth=84.0;
        const CGFloat valColWidth=innerWidth-keyColWidth-10.0; // 230 pt

        NSViewController *vc=[NSViewController new];
        NSView *container=[[NSView alloc] initWithFrame:NSMakeRect(0,0,popoverWidth,236)];

        // Header row: Title + live status pill + Pin + Close
        NSTextField *title=[NSTextField labelWithString:VIMLocalized(@"session.perf.title", @"Performance Monitor")];
        title.font=[NSFont systemFontOfSize:13 weight:NSFontWeightSemibold];
        title.textColor=NSColor.labelColor;
        [title setContentHuggingPriority:NSLayoutPriorityRequired forOrientation:NSLayoutConstraintOrientationHorizontal];
        [title setContentCompressionResistancePriority:NSLayoutPriorityRequired forOrientation:NSLayoutConstraintOrientationHorizontal];

        VIMPerfPillView *statusPill=[VIMPerfPillView new];
        statusPill.cornerRadius=8.5;
        statusPill.pillAlpha=0.14;
        statusPill.pillTintColor=NSColor.systemGreenColor;
        statusPill.translatesAutoresizingMaskIntoConstraints=NO;
        VIMPerfPillView *statusDot=[VIMPerfPillView new];
        statusDot.cornerRadius=3.0;
        statusDot.pillAlpha=1.0;
        statusDot.pillTintColor=NSColor.systemGreenColor;
        statusDot.translatesAutoresizingMaskIntoConstraints=NO;
        NSTextField *statusLabel=[NSTextField labelWithString:VIMLocalized(@"session.perf.status.running", @"Active")];
        statusLabel.font=[NSFont systemFontOfSize:10.5 weight:NSFontWeightMedium];
        statusLabel.textColor=NSColor.labelColor;
        statusLabel.usesSingleLineMode=YES;
        NSStackView *pillStack=[NSStackView stackViewWithViews:@[statusDot,statusLabel]];
        pillStack.orientation=NSUserInterfaceLayoutOrientationHorizontal;
        pillStack.alignment=NSLayoutAttributeCenterY;
        pillStack.spacing=5;
        pillStack.translatesAutoresizingMaskIntoConstraints=NO;
        [statusPill addSubview:pillStack];
        [NSLayoutConstraint activateConstraints:@[
            [statusDot.widthAnchor constraintEqualToConstant:6],
            [statusDot.heightAnchor constraintEqualToConstant:6],
            [pillStack.leadingAnchor constraintEqualToAnchor:statusPill.leadingAnchor constant:7],
            [pillStack.trailingAnchor constraintEqualToAnchor:statusPill.trailingAnchor constant:-7],
            [pillStack.topAnchor constraintEqualToAnchor:statusPill.topAnchor constant:2.5],
            [pillStack.bottomAnchor constraintEqualToAnchor:statusPill.bottomAnchor constant:-2.5],
        ]];
        self.perfStatusPill=statusPill;
        self.perfStatusDot=statusDot;
        self.perfStatusLabel=statusLabel;

        NSView *headerSpacer=[NSView new];
        [headerSpacer setContentHuggingPriority:1 forOrientation:NSLayoutConstraintOrientationHorizontal];

        NSButton *pinBtn=[NSButton buttonWithImage:[NSImage imageWithSystemSymbolName:@"pin" accessibilityDescription:VIMLocalized(@"session.perf.pin", @"Keep Performance Monitor Open")] target:self action:@selector(togglePerformanceHUDPin:)];
        pinBtn.bordered=NO;
        pinBtn.translatesAutoresizingMaskIntoConstraints=NO;
        self.perfPinButton=pinBtn;
        [self updatePerformancePinButtonAppearance];

        NSImage *closeSym=[NSImage imageWithSystemSymbolName:@"xmark" accessibilityDescription:VIMLocalized(@"session.perf.close", @"Close Performance Monitor")];
        NSImageSymbolConfiguration *closeCfg=[NSImageSymbolConfiguration configurationWithPointSize:11.5 weight:NSFontWeightMedium];
        NSButton *closeBtn=[NSButton buttonWithImage:[closeSym imageWithSymbolConfiguration:closeCfg]?:closeSym target:self action:@selector(closePerformanceHUD:)];
        closeBtn.bordered=NO;
        closeBtn.contentTintColor=NSColor.secondaryLabelColor;
        closeBtn.toolTip=VIMLocalized(@"session.perf.close", @"Close Performance Monitor");
        [closeBtn setAccessibilityLabel:VIMLocalized(@"session.perf.close", @"Close Performance Monitor")];
        closeBtn.translatesAutoresizingMaskIntoConstraints=NO;

        NSStackView *headerRow=[NSStackView stackViewWithViews:@[title,statusPill,headerSpacer,pinBtn,closeBtn]];
        headerRow.orientation=NSUserInterfaceLayoutOrientationHorizontal;
        headerRow.alignment=NSLayoutAttributeCenterY;
        headerRow.spacing=7;

        // 3-Column KPI Strip (Frame Rate | Host CPU | Host Memory)
        NSTextField *fpsVal=nil,*fpsSub=nil,*cpuVal=nil,*cpuSub=nil,*memVal=nil,*memSub=nil;
        VIMHUDCardView *fpsCard=[self makePerformanceKPICardWithTitle:VIMLocalized(@"session.perf.kpi.fps", @"Frame Rate") valueLabel:&fpsVal subLabel:&fpsSub];
        VIMHUDCardView *cpuCard=[self makePerformanceKPICardWithTitle:VIMLocalized(@"session.perf.kpi.cpu", @"Host CPU") valueLabel:&cpuVal subLabel:&cpuSub];
        VIMHUDCardView *memCard=[self makePerformanceKPICardWithTitle:VIMLocalized(@"session.perf.kpi.memory", @"Host Memory") valueLabel:&memVal subLabel:&memSub];
        self.perfFPSValueLabel=fpsVal;self.perfFPSSubLabel=fpsSub;
        self.perfCPUValueLabel=cpuVal;self.perfCPUSubLabel=cpuSub;
        self.perfMemValueLabel=memVal;self.perfMemSubLabel=memSub;
        fpsSub.preferredMaxLayoutWidth=110;
        cpuSub.preferredMaxLayoutWidth=78;
        memSub.preferredMaxLayoutWidth=78;

        NSStackView *kpiStrip=[NSStackView stackViewWithViews:@[fpsCard,cpuCard,memCard]];
        kpiStrip.orientation=NSUserInterfaceLayoutOrientationHorizontal;
        kpiStrip.alignment=NSLayoutAttributeTop;
        kpiStrip.spacing=6;

        NSBox *sep=[NSBox new];
        sep.boxType=NSBoxSeparator;

        // Detail NSGridView
        NSTextField *(^makeKey)(NSString *)=^NSTextField *(NSString *text){
            NSTextField *f=[NSTextField labelWithString:text?:@""];
            f.font=[NSFont systemFontOfSize:11.5 weight:NSFontWeightMedium];
            f.textColor=NSColor.secondaryLabelColor;
            f.lineBreakMode=NSLineBreakByTruncatingTail;
            f.usesSingleLineMode=YES;
            [f setContentHuggingPriority:NSLayoutPriorityRequired forOrientation:NSLayoutConstraintOrientationHorizontal];
            [f setContentCompressionResistancePriority:NSLayoutPriorityRequired forOrientation:NSLayoutConstraintOrientationHorizontal];
            return f;
        };
        NSTextField *(^makeVal)(CGFloat)=^NSTextField *(CGFloat maxW){
            NSTextField *f=[NSTextField wrappingLabelWithString:@"—"];
            f.font=[NSFont monospacedDigitSystemFontOfSize:11.5 weight:NSFontWeightRegular];
            f.textColor=NSColor.labelColor;
            f.lineBreakMode=NSLineBreakByWordWrapping;
            f.maximumNumberOfLines=0;
            f.preferredMaxLayoutWidth=maxW;
            [f setContentCompressionResistancePriority:NSLayoutPriorityRequired forOrientation:NSLayoutConstraintOrientationVertical];
            return f;
        };

        NSTextField *dispVal=makeVal(valColWidth);
        NSTextField *gpuVal=makeVal(valColWidth);
        NSTextField *procVal=makeVal(valColWidth);
        self.perfDisplayLabel=dispVal;
        self.perfGPULabel=gpuVal;
        self.perfCPULabel=procVal;

        NSMutableArray<NSArray<NSView *> *> *gridRows=[NSMutableArray arrayWithObjects:
            @[makeKey(VIMLocalized(@"session.perf.row.display", @"Display")),dispVal],
            @[makeKey(VIMLocalized(@"session.perf.row.graphics", @"Graphics")),gpuVal],
            @[makeKey(VIMLocalized(@"session.perf.row.processor", @"Processor")),procVal],
            nil];

        if(self.machine.windowsGuest) {
            VIMPerfPillView *toolsDot=[VIMPerfPillView new];
            toolsDot.cornerRadius=3.5;
            toolsDot.pillAlpha=1.0;
            toolsDot.pillTintColor=NSColor.tertiaryLabelColor;
            toolsDot.translatesAutoresizingMaskIntoConstraints=NO;
            NSTextField *toolsVal=makeVal(valColWidth-13.0);
            self.perfToolsDot=toolsDot;
            self.perfToolsLabel=toolsVal;
            NSView *toolsContainer=[NSView new];
            toolsContainer.translatesAutoresizingMaskIntoConstraints=NO;
            toolsVal.translatesAutoresizingMaskIntoConstraints=NO;
            [toolsContainer addSubview:toolsDot];
            [toolsContainer addSubview:toolsVal];
            [NSLayoutConstraint activateConstraints:@[
                [toolsDot.leadingAnchor constraintEqualToAnchor:toolsContainer.leadingAnchor],
                [toolsDot.topAnchor constraintEqualToAnchor:toolsContainer.topAnchor constant:4],
                [toolsDot.widthAnchor constraintEqualToConstant:7],
                [toolsDot.heightAnchor constraintEqualToConstant:7],
                [toolsVal.leadingAnchor constraintEqualToAnchor:toolsDot.trailingAnchor constant:6],
                [toolsVal.trailingAnchor constraintEqualToAnchor:toolsContainer.trailingAnchor],
                [toolsVal.topAnchor constraintEqualToAnchor:toolsContainer.topAnchor],
                [toolsVal.bottomAnchor constraintEqualToAnchor:toolsContainer.bottomAnchor],
            ]];
            [gridRows addObject:@[makeKey(VIMLocalized(@"session.perf.row.guest-tools", @"Guest Tools")),toolsContainer]];
        }

        NSGridView *grid=[NSGridView gridViewWithViews:gridRows];
        grid.rowSpacing=7;
        grid.columnSpacing=10;
        grid.xPlacement=NSGridCellPlacementLeading;
        grid.yPlacement=NSGridCellPlacementTop;
        [grid columnAtIndex:0].width=keyColWidth;
        [grid columnAtIndex:1].width=valColWidth;

        NSStackView *stack=[NSStackView stackViewWithViews:@[headerRow,kpiStrip,sep,grid]];
        stack.orientation=NSUserInterfaceLayoutOrientationVertical;
        stack.alignment=NSLayoutAttributeLeading;
        stack.spacing=10;
        stack.edgeInsets=NSEdgeInsetsMake(12,14,14,14);
        stack.translatesAutoresizingMaskIntoConstraints=NO;
        [container addSubview:stack];

        [NSLayoutConstraint activateConstraints:@[
            [stack.leadingAnchor constraintEqualToAnchor:container.leadingAnchor],
            [stack.trailingAnchor constraintEqualToAnchor:container.trailingAnchor],
            [stack.topAnchor constraintEqualToAnchor:container.topAnchor],
            [stack.bottomAnchor constraintEqualToAnchor:container.bottomAnchor],
            [stack.widthAnchor constraintEqualToConstant:popoverWidth],
            [headerRow.widthAnchor constraintEqualToConstant:innerWidth],
            [kpiStrip.widthAnchor constraintEqualToConstant:innerWidth],
            [sep.widthAnchor constraintEqualToConstant:innerWidth],
            [grid.widthAnchor constraintEqualToConstant:innerWidth],
            [fpsCard.widthAnchor constraintEqualToConstant:126],
            [cpuCard.widthAnchor constraintEqualToConstant:93],
            [memCard.widthAnchor constraintEqualToConstant:93],
            [cpuCard.heightAnchor constraintEqualToAnchor:fpsCard.heightAnchor],
            [memCard.heightAnchor constraintEqualToAnchor:fpsCard.heightAnchor],
            [pinBtn.widthAnchor constraintEqualToConstant:20],
            [pinBtn.heightAnchor constraintEqualToConstant:20],
            [closeBtn.widthAnchor constraintEqualToConstant:20],
            [closeBtn.heightAnchor constraintEqualToConstant:20],
        ]];
        vc.view=container;
        NSPopover *popover=[NSPopover new];
        popover.contentViewController=vc;
        popover.behavior=self.performancePopoverPinned?NSPopoverBehaviorApplicationDefined:NSPopoverBehaviorSemitransient;
        popover.animates=YES;
        popover.delegate=self;
        self.performancePopover=popover;
    } else {
        [self updatePerformancePinButtonAppearance];
    }
    self.perfLastCPUNanos=0;
    self.perfLastSampleTime=0;
    self.perfLastCPUPct=-1.0;
    [self refreshPerformanceHUD];
    // Never push a user-triggered (sender != nil) or already-visible window
    // behind other apps. Only order back when an unattended --background
    // diagnostic probe (sender == nil) opens the HUD on a still-hidden window.
    if(sender==nil&&VIMLaunchedInBackground()) {
        if(!self.window.visible)[self.window orderBack:nil];
    } else {
        [self.window orderFront:nil];
    }
    [self.performancePopover.contentViewController.view layoutSubtreeIfNeeded];

    BOOL anchored=NO;
    if(self.window.toolbar.visible) {
        VIMDeviceToolbarControl *ctrl=[self visibleDeviceToolbarControl];
        if(ctrl) {
            NSUInteger idx=[ctrl.items indexOfObjectPassingTest:^BOOL(NSToolbarItem *it,NSUInteger i,BOOL *stop){
                (void)i;(void)stop;
                return [it.itemIdentifier isEqualToString:@"GuestStats"];
            }];
            if(idx!=NSNotFound) {
                CGFloat x=0;
                for(NSUInteger j=0;j<idx;j++) {
                    CGFloat w=[ctrl widthForSegment:(NSInteger)j];
                    x+=(w>0?w:32.0);
                }
                CGFloat segW=[ctrl widthForSegment:(NSInteger)idx];
                if(segW<=0)segW=32.0;
                NSRect segRect=NSMakeRect(x,0,segW,NSHeight(ctrl.bounds));
                [self.performancePopover showRelativeToRect:segRect ofView:ctrl preferredEdge:NSRectEdgeMinY];
                anchored=YES;
            }
        }
        if(!anchored) {
            if(@available(macOS 14.0,*)) {
                NSToolbarItem *statsItem=[self visibleToolbarItemWithIdentifier:@"GuestStats"];
                if(statsItem) {
                    [self.performancePopover showRelativeToToolbarItem:statsItem];
                    anchored=YES;
                }
            }
        }
    }
    if(!anchored) {
        NSView *anchor=self.displayView?:self.window.contentView;
        const CGFloat popW=352.0;
        CGFloat viewW=NSWidth(anchor.bounds);
        CGFloat margin=popW/2.0+16.0;
        CGFloat anchorX=(viewW>popW+32.0)?(viewW-margin):(viewW/2.0);
        NSRect rect=NSMakeRect(anchorX-1.0,MAX(16.0,NSMaxY(anchor.bounds)-12.0),2.0,2.0);
        [self.performancePopover showRelativeToRect:rect ofView:anchor preferredEdge:NSRectEdgeMinY];
    }

    [self.performanceTimer invalidate];
    __weak VIMSession *weakSelf=self;
    // 0.25s warm-up tick so Host CPU % immediately reflects a real delta instead of 0%.
    self.performanceTimer=[NSTimer scheduledTimerWithTimeInterval:0.25 repeats:NO block:^(NSTimer *timer){
        (void)timer;
        VIMSession *s=weakSelf;
        if(!s||!s.performancePopover.shown)return;
        [s refreshPerformanceHUD];
        s.performanceTimer=[NSTimer scheduledTimerWithTimeInterval:1.0 repeats:YES block:^(NSTimer *repeatTimer){
            (void)repeatTimer;
            [weakSelf refreshPerformanceHUD];
        }];
    }];
}
- (void)popoverDidShow:(NSNotification *)notification {
    if(notification.object==self.performancePopover) {
        [self.displayView refreshNativeCursor];
    }
}
- (void)popoverDidClose:(NSNotification *)notification {
    if(notification.object==self.performancePopover) {
        [self.performanceTimer invalidate];
        self.performanceTimer=nil;
        [self.displayView refreshNativeCursor];
    }
}
- (void)refreshPerformanceHUD {
    if(!self.perfDisplayLabel)return;
    NSDictionary *snap=[self.displayView livePerformanceSnapshot];
    NSUInteger fps=[snap[@"FPS"] unsignedIntegerValue];
    double p50=[snap[@"P50Ms"] doubleValue],p90=[snap[@"P90Ms"] doubleValue];
    NSUInteger pw=[snap[@"PixelWidth"] unsignedIntegerValue],ph=[snap[@"PixelHeight"] unsignedIntegerValue];
    double rawScale=[snap[@"GuestScale"] doubleValue];
    if(rawScale<=0.01)rawScale=[snap[@"BackingScale"] doubleValue];
    if(rawScale<=0.01)rawScale=1.0;
    double guestScale=round(rawScale*100.0)/100.0;
    NSString *scalerKey=[snap[@"ScalingFilter"] isKindOfClass:NSString.class]?snap[@"ScalingFilter"]:self.effectiveDisplayScalingFilter;
    NSString *scalerName=VIMLocalizedScalerDisplayName(scalerKey);
    NSUInteger targetHz=[snap[@"TargetRefreshHz"] unsignedIntegerValue];
    if(targetHz==0)targetHz=self.activeRefreshRateHz?:self.detectedHostRefreshRateHz;
    NSString *cs=[snap[@"ColorSpace"] isKindOfClass:NSString.class]&&[snap[@"ColorSpace"] length]
        ?snap[@"ColorSpace"]
        :(self.window.colorSpace.localizedName?:@"sRGB");

    // Status pill
    if(self.isPaused) {
        self.perfStatusPill.pillTintColor=NSColor.systemOrangeColor;
        self.perfStatusDot.pillTintColor=NSColor.systemOrangeColor;
        self.perfStatusLabel.stringValue=VIMLocalized(@"session.perf.status.paused", @"Paused");
    } else if(fps>0) {
        self.perfStatusPill.pillTintColor=NSColor.systemGreenColor;
        self.perfStatusDot.pillTintColor=NSColor.systemGreenColor;
        self.perfStatusLabel.stringValue=VIMLocalized(@"session.perf.status.running", @"Active");
    } else {
        self.perfStatusPill.pillTintColor=NSColor.secondaryLabelColor;
        self.perfStatusDot.pillTintColor=NSColor.secondaryLabelColor;
        self.perfStatusLabel.stringValue=VIMLocalized(@"session.perf.status.idle", @"Idle");
    }

    // KPI 1: Frame Rate
    if(self.isPaused) {
        self.perfFPSValueLabel.stringValue=VIMLocalized(@"session.perf.status.paused", @"Paused");
        self.perfFPSSubLabel.stringValue=[NSString stringWithFormat:VIMLocalized(@"session.perf.hz", @"%lu Hz"),(unsigned long)targetHz];
    } else if(fps>0) {
        self.perfFPSValueLabel.stringValue=[NSString stringWithFormat:VIMLocalized(@"session.perf.fps-value", @"%lu FPS"),(unsigned long)fps];
        self.perfFPSSubLabel.stringValue=[NSString stringWithFormat:VIMLocalized(@"session.perf.frame-time-hz", @"%.1f / %.1f ms · %lu Hz"),p50,p90,(unsigned long)targetHz];
    } else {
        self.perfFPSValueLabel.stringValue=VIMLocalized(@"session.perf.status.idle", @"Idle");
        self.perfFPSSubLabel.stringValue=[NSString stringWithFormat:VIMLocalized(@"session.perf.hz", @"%lu Hz"),(unsigned long)targetHz];
    }

    // Process CPU % (Mach timebase converted + child virgl_render_server) & physical footprint
    NSUInteger vcpus=MAX((NSUInteger)1,[self.machine.configuration[@"CPUCount"] unsignedIntegerValue]);
    NSUInteger memMiB=[self.machine.configuration[@"MemoryMiB"] unsignedIntegerValue];
    NSString *backendLabel=self.launchedCPUBackend;
    if(!backendLabel.length) {
#if TARGET_CPU_ARM64
        backendLabel=VIMCPUUsesEmulation(self.machine.configuration,YES)?@"TCG":@"Hybrid";
#else
        backendLabel=@"HVF";
#endif
    }
    uint64_t totalNanos=0,footprintBytes=0;
    BOOL sampled=(self.task.running&&self.task.processIdentifier>0&&
                  VIMSampleProcessTreeCPUAndFootprint(self.task.processIdentifier,&totalNanos,&footprintBytes));
    if(sampled) {
        CFTimeInterval now=CACurrentMediaTime();
        if(self.perfLastSampleTime>0&&now>self.perfLastSampleTime&&totalNanos>=self.perfLastCPUNanos) {
            self.perfLastCPUPct=((double)(totalNanos-self.perfLastCPUNanos)/1e9)/(now-self.perfLastSampleTime)*100.0;
        }
        self.perfLastCPUNanos=totalNanos;
        self.perfLastSampleTime=now;
    }

    // KPI 2: Host CPU
    self.perfCPUValueLabel.stringValue=(sampled&&self.perfLastCPUPct>=0.0)
        ?[NSString stringWithFormat:@"%.0f%%",self.perfLastCPUPct]
        :@"—";
    self.perfCPUSubLabel.stringValue=[NSString stringWithFormat:VIMLocalized(@"session.perf.vcpu-count", @"%lu vCPU"),(unsigned long)vcpus];

    // KPI 3: Host Memory
    double footprintGB=(double)footprintBytes/(1024.0*1024.0*1024.0);
    self.perfMemValueLabel.stringValue=sampled?[NSString stringWithFormat:@"%.1f GB",footprintGB]:@"—";
    self.perfMemSubLabel.stringValue=[NSString stringWithFormat:VIMLocalized(@"session.perf.kpi.vm-ram", @"%.0f GB VM"),memMiB/1024.0];

    // Detail Row 1: Display
    NSMutableArray<NSString *> *dispParts=[NSMutableArray new];
    if(pw>0&&ph>0) {
        [dispParts addObject:[NSString stringWithFormat:@"%lu × %lu (%g×)",(unsigned long)pw,(unsigned long)ph,guestScale]];
    } else {
        [dispParts addObject:[NSString stringWithFormat:@"%g×",guestScale]];
    }
    if(self.machine.windowsGuest&&self.windowsAgent.isConnected) {
        NSInteger dpi=self.windowsAgent.guestActiveDPI>0?self.windowsAgent.guestActiveDPI:self.windowsAgent.guestDPI;
        if(dpi>0) {
            NSUInteger dpiPct=(NSUInteger)llround((double)dpi*100.0/96.0);
            [dispParts addObject:[NSString stringWithFormat:@"%lu%% DPI",(unsigned long)dpiPct]];
        }
    }
    [dispParts addObject:scalerName];
    [dispParts addObject:cs];
    self.perfDisplayLabel.stringValue=[dispParts componentsJoinedByString:@" · "];

    // Detail Row 2: Graphics
    if(self.machine.windowsGuest) {
        BOOL stdVga=self.launchedWindowsGPU.length?[self.launchedWindowsGPU isEqual:@"vga"]:
            [(NSProcessInfo.processInfo.environment[@"VIM_WINDOWS_GPU"]?:self.machine.configuration[@"WindowsGPU"]) isEqual:@"vga"];
        NSString *activeBackend=self.launchedNeptuneBackend.length?self.launchedNeptuneBackend:
            (self.forceDXMTFallback?@"dxmt":(VIMResolveRequestedNeptuneBackend(self.machine.configuration,NSProcessInfo.processInfo.environment,NULL,NULL)?:@"dxmt"));
        if([self.launchedWindowsGPU isEqual:@"vmware-svga"]) {
            self.perfGPULabel.stringValue=@"VMware SVGA 3D";
        } else if(stdVga) {
            self.perfGPULabel.stringValue=[NSString stringWithFormat:@"%@ · %@",
                VIMLocalized(@"session.perf.standard-vga", @"Standard VGA"),
                VIMLocalized(@"session.perf.2d-framebuffer", @"2D Framebuffer")];
        } else {
            NSString *gpuName=[activeBackend isEqual:@"d3dmetal"]
                ?@"Neptune VirtIO-GPU (D3DMetal)"
                :@"Neptune VirtIO-GPU (DXMT)";
            NSUInteger vramGiB=(self.launchedWindowsVRAMMiB?:VIMWindowsEffectiveVRAMMiB(self.machine.guest,self.machine.configuration))/1024;
            self.perfGPULabel.stringValue=[NSString stringWithFormat:VIMLocalized(@"session.perf.gpu-neptune-detail-vram", @"%@ · D3D8–D3D11 / Aero Glass · %lu GB VRAM"),gpuName,(unsigned long)vramGiB];
        }
    } else {
        NSString *gpuName=self.machine.preMetalGuest?@"OpenGL":@"Apple Metal PVG";
        NSString *api=self.machine.preMetalGuest?@"OpenCL 1.2":([self.machine.guest isEqual:@"mojave"]?@"Metal + OpenCL 1.2":@"Metal");
        self.perfGPULabel.stringValue=[NSString stringWithFormat:@"%@ · %@",gpuName,api];
    }

    // Detail Row 3: Processor
    self.perfCPULabel.stringValue=[NSString stringWithFormat:VIMLocalized(@"session.perf.vcpu-backend", @"%lu vCPU · %@"),(unsigned long)vcpus,backendLabel];

    // Detail Row 4: Guest Tools (Windows guests)
    if(self.machine.windowsGuest&&self.perfToolsLabel&&self.perfToolsDot) {
        if(self.windowsAgent.isConnected) {
            NSString *drv=self.windowsAgent.driverVersion.length?self.windowsAgent.driverVersion:@"—";
            NSString *agt=self.windowsAgent.agentVersion.length?self.windowsAgent.agentVersion:@"—";
            self.perfToolsDot.pillTintColor=NSColor.systemGreenColor;
            self.perfToolsLabel.stringValue=[NSString stringWithFormat:
                VIMLocalized(@"session.perf.tools.connected", @"Connected · Driver %@ · Agent %@"),drv,agt];
        } else if(self.vmwareTools.isConnected) {
            self.perfToolsDot.pillTintColor=NSColor.systemGreenColor;
            self.perfToolsLabel.stringValue=@"VMware Tools";
        } else {
            NSDictionary *persisted=[self readPersistedGuestToolsStatus];
            NSString *drv=[persisted[@"DriverVersion"] isKindOfClass:NSString.class]?persisted[@"DriverVersion"]:@"";
            NSString *agt=[persisted[@"AgentVersion"] isKindOfClass:NSString.class]?persisted[@"AgentVersion"]:@"";
            if(drv.length||agt.length) {
                self.perfToolsDot.pillTintColor=NSColor.systemOrangeColor;
                self.perfToolsLabel.stringValue=[NSString stringWithFormat:
                    VIMLocalized(@"session.perf.tools.offline-installed", @"Offline · Last seen %@ / %@"),
                    drv.length?drv:@"—",agt.length?agt:@"—"];
            } else {
                self.perfToolsDot.pillTintColor=NSColor.tertiaryLabelColor;
                self.perfToolsLabel.stringValue=VIMLocalized(@"session.perf.tools.not-installed", @"Not connected");
            }
        }
    }
}
- (void)scheduleResize {
    [self scheduleResizeWithDelay:self.machine.windowsGuest?0.20:0.15];
}
- (void)scheduleResizeWithDelay:(NSTimeInterval)delay {
    if(!self.resizeArmed||self.displayModePending||self.hostAssemblyDisplayBootstrap)return;
    if(self.machine.windowsGuest&&!self.dynamicResolutionEnabled)return;
    [self.resizeTimer invalidate];
    __weak VIMSession *weakSelf=self;
    self.resizeTimer=[NSTimer scheduledTimerWithTimeInterval:delay repeats:NO block:^(NSTimer *timer){
        VIMSession *session=weakSelf;
        if(!session.task.running)return;
        if(session.machine.windowsGuest) {
            if(timer!=session.resizeTimer||!session.dynamicResolutionEnabled)return;
            CGFloat factor=session.windowsEffectiveBackingScale;
            BOOL preserve=session.preservingPersistedAutoFitTarget;
            session.preservingPersistedAutoFitTarget=NO;
            NSSize currentView=session.displayView.bounds.size;
            NSSize persisted=session.persistedAutoFitLogicalSize;
            if(persisted.width<=0||persisted.height<=0)persisted=[session storedAutoFitLogicalSize];
            NSSize effectiveLogical=VIMEffectiveAutoFitLogicalSize(currentView,persisted,preserve);
            BOOL xp=VIMIsXPWindowsGuest(session.machine.guest);
            NSSize pixels=NSEqualSizes(effectiveLogical,currentView)
                ?[session windowsRequestedPixelSizeForFactor:factor]
                :VIMRequestedWindowsGuestPixelSizeWithin(effectiveLogical,factor,xp?3840.0:5120.0,xp?2160.0:2880.0);
            if(!session.window.inLiveResize&&!preserve&&effectiveLogical.width>0&&effectiveLogical.height>0&&
               !NSEqualSizes(effectiveLogical,session.persistedAutoFitLogicalSize)) {
                session.persistedAutoFitLogicalSize=effectiveLogical;
                if([session.machine respondsToSelector:@selector(saveSettings:error:)]&&
                   !(session.window.styleMask&NSWindowStyleMaskFullScreen)) {
                    [session.machine saveSettings:@{
                        @"AutoFitWidth":@((NSInteger)effectiveLogical.width),
                        @"AutoFitHeight":@((NSInteger)effectiveLogical.height),
                    } error:nil];
                }
            }
            [session requestWindowsResolution:pixels];
            if(!session.window.inLiveResize)
                [session syncWindowsDisplayScalingExplicit:NO forPixelSize:pixels factor:factor];
            return;
        }
        BOOL retina=[session.displayMode isEqual:@"retina"];
        CGFloat factor=retina?2:(session.retinaEnabled?VIMEffectiveBackingScale(session.window):1);
        NSSize pixels=VIMRequestedGuestPixelSizeWithin(session.displayView.bounds.size,factor,
            session.machine.preMetalGuest,retina,session.openGLLargeResizeReady,session.machine.guestDisplayMaxWidth);
        if(NSEqualSizes(pixels,session.lastRequestedSize))return;
        session.lastRequestedSize=pixels;
        [session.displayConnection requestWidth:pixels.width height:pixels.height
            density:session.machine.preMetalGuest?(retina?2:1):0];
    }];
}

#pragma mark - Windows Express Install UX

- (void)showExpressStartingScreen {
    [self ensureWindow];
    [self installWindowControls:NO];
    self.window.title=self.machine.name;
    self.window.subtitle=@"";
    NSView *content=[NSView new];
    content.wantsLayer=YES;
    self.window.contentView=content;

    NSVisualEffectView *backdrop=[[NSVisualEffectView alloc] initWithFrame:content.bounds];
    backdrop.material=NSVisualEffectMaterialUnderWindowBackground;
    backdrop.blendingMode=NSVisualEffectBlendingModeBehindWindow;
    backdrop.state=NSVisualEffectStateFollowsWindowActiveState;
    backdrop.translatesAutoresizingMaskIntoConstraints=NO;
    [content addSubview:backdrop];
    self.expressBackdropView=backdrop;

    VIMExpressOverlayView *overlay=[[VIMExpressOverlayView alloc] initWithFrame:content.bounds];
    overlay.translatesAutoresizingMaskIntoConstraints=NO;
    overlay.scrimText=self.expressState.inRebootTransition
        ?VIMLocalized(@"express.overlay.scrim.restarting", @"Restarting Windows…")
        :VIMLocalized(@"express.overlay.scrim.starting", @"Starting Windows…");
    overlay.scrimVisible=YES;
    [content addSubview:overlay];
    self.expressOverlayView=overlay;

    [NSLayoutConstraint activateConstraints:@[
        [backdrop.leadingAnchor constraintEqualToAnchor:content.leadingAnchor],
        [backdrop.trailingAnchor constraintEqualToAnchor:content.trailingAnchor],
        [backdrop.topAnchor constraintEqualToAnchor:content.topAnchor],
        [backdrop.bottomAnchor constraintEqualToAnchor:content.bottomAnchor],
        [overlay.leadingAnchor constraintEqualToAnchor:content.leadingAnchor],
        [overlay.trailingAnchor constraintEqualToAnchor:content.trailingAnchor],
        [overlay.topAnchor constraintEqualToAnchor:content.topAnchor],
        [overlay.bottomAnchor constraintEqualToAnchor:content.bottomAnchor],
    ]];
    [self refreshExpressOverlayUI];
}

- (void)attachExpressOverlayWithInitialScrim:(BOOL)initialScrim {
    NSView *content=self.window.contentView;
    if(!content||!self.displayView)return;

    if(!self.expressBackdropView||self.expressBackdropView.superview!=content) {
        [self.expressBackdropView removeFromSuperview];
        NSVisualEffectView *backdrop=[[NSVisualEffectView alloc] initWithFrame:content.bounds];
        backdrop.material=NSVisualEffectMaterialUnderWindowBackground;
        backdrop.blendingMode=NSVisualEffectBlendingModeBehindWindow;
        backdrop.state=NSVisualEffectStateFollowsWindowActiveState;
        backdrop.translatesAutoresizingMaskIntoConstraints=NO;
        [content addSubview:backdrop positioned:NSWindowBelow relativeTo:self.displayView];
        [NSLayoutConstraint activateConstraints:@[
            [backdrop.leadingAnchor constraintEqualToAnchor:content.leadingAnchor],
            [backdrop.trailingAnchor constraintEqualToAnchor:content.trailingAnchor],
            [backdrop.topAnchor constraintEqualToAnchor:content.topAnchor],
            [backdrop.bottomAnchor constraintEqualToAnchor:content.bottomAnchor],
        ]];
        self.expressBackdropView=backdrop;
    }

    if(!self.expressOverlayView||self.expressOverlayView.superview!=content) {
        [self.expressOverlayView removeFromSuperview];
        VIMExpressOverlayView *overlay=[[VIMExpressOverlayView alloc] initWithFrame:content.bounds];
        overlay.translatesAutoresizingMaskIntoConstraints=NO;
        __weak VIMSession *weakSelf=self;
        overlay.onPreviewSlotRectChanged=^(NSRect slotRect){
            VIMSession *s=weakSelf;
            if(!s||!s.displayView||!s.expressState.shouldShowOverlay)return;
            s.displayView.customPresentationCornerRadius=10.0;
            s.displayView.customPresentationRect=slotRect;
        };
        overlay.onTakeOverManually=^{
            [weakSelf takeOverExpressInstallManually];
        };
        overlay.onShowLog=^{
            [weakSelf showGuestDiagnostics:weakSelf];
        };
        [content addSubview:overlay positioned:NSWindowAbove relativeTo:self.displayView];
        [NSLayoutConstraint activateConstraints:@[
            [overlay.leadingAnchor constraintEqualToAnchor:content.leadingAnchor],
            [overlay.trailingAnchor constraintEqualToAnchor:content.trailingAnchor],
            [overlay.topAnchor constraintEqualToAnchor:content.topAnchor],
            [overlay.bottomAnchor constraintEqualToAnchor:content.bottomAnchor],
        ]];
        self.expressOverlayView=overlay;
    }

    self.expressOverlayView.alphaValue=1.0;
    self.displayView.inputLocked=YES;
    if(initialScrim) {
        self.expressOverlayView.scrimText=self.expressState.inRebootTransition
            ?[self expressLocalizedRestartSummaryForSubstatus:self.expressState.substatus]
            :VIMLocalized(@"express.overlay.scrim.starting", @"Starting Windows…");
        self.expressOverlayView.scrimVisible=(self.displayView.completedFrames==0||self.displayView.displaySleeping||self.expressState.inRebootTransition);
    } else {
        self.expressOverlayView.scrimVisible=self.displayView.displaySleeping;
    }
    [self refreshExpressOverlayUI];
    [content layoutSubtreeIfNeeded];
    if(!NSIsEmptyRect(self.expressOverlayView.previewSlotRect)) {
        self.displayView.customPresentationCornerRadius=10.0;
        self.displayView.customPresentationRect=self.expressOverlayView.previewSlotRect;
    }
}

- (void)detachExpressOverlayAnimated:(BOOL)animated duration:(NSTimeInterval)duration completion:(nullable dispatch_block_t)completion {
    VIMExpressOverlayView *overlay=self.expressOverlayView;
    NSVisualEffectView *backdrop=self.expressBackdropView;
    if(!overlay&&!backdrop) {
        self.displayView.customPresentationRect=NSZeroRect;
        self.displayView.inputLocked=NO;
        if(completion)completion();
        return;
    }
    __weak VIMSession *weakSelf=self;
    void (^finishCleanup)(void)=^{
        VIMSession *s=weakSelf;
        if(!s)return;
        if(s.expressOverlayView==overlay){[overlay removeFromSuperview];s.expressOverlayView=nil;}
        if(s.expressBackdropView==backdrop){[backdrop removeFromSuperview];s.expressBackdropView=nil;}
        s.displayView.inputLocked=s.task.running&&s.expressInputLocked;
        if(s.task.running&&!s.expressInputLocked&&s.window.isKeyWindow&&!s.window.attachedSheet) {
            [s.window makeFirstResponder:s.displayView];
        }
        if(completion)completion();
    };
    if(!animated||duration<=0.001) {
        [self.displayView animateCustomPresentationRect:NSZeroRect cornerRadius:0.0 duration:0.0 completion:finishCleanup];
        return;
    }
    [NSAnimationContext runAnimationGroup:^(NSAnimationContext *ctx){
        ctx.duration=duration;
        overlay.animator.alphaValue=0.0;
    } completionHandler:nil];
    [self.displayView animateCustomPresentationRect:NSZeroRect cornerRadius:0.0 duration:duration completion:finishCleanup];
}

- (NSString *)expressLocalizedStepTitleForID:(NSString *)stepID {
    if([stepID isEqualToString:VIMExpressStepInstallingWindows])
        return VIMLocalized(@"express.step.installing-windows", @"Installing Windows");
    if([stepID isEqualToString:VIMExpressStepInstallingUpdates])
        return VIMLocalized(@"express.step.installing-updates", @"Installing updates");
    if([stepID isEqualToString:VIMExpressStepInstallingDrivers])
        return VIMLocalized(@"express.step.installing-drivers", @"Installing drivers & tools");
    if([stepID isEqualToString:VIMExpressStepEnablingAero])
        return VIMLocalized(@"express.step.enabling-aero", @"Enabling Aero Glass");
    if([stepID isEqualToString:VIMExpressStepReady])
        return VIMLocalized(@"express.step.ready", @"Ready");
    return stepID?:@"";
}

- (NSString *)expressLocalizedMilestoneTitleForID:(NSString *)stepID {
    if([stepID isEqualToString:VIMExpressStepInstallingWindows])
        return VIMLocalized(@"express.milestone.windows", @"Windows");
    if([stepID isEqualToString:VIMExpressStepInstallingUpdates])
        return VIMLocalized(@"express.milestone.updates", @"Updates");
    if([stepID isEqualToString:VIMExpressStepInstallingDrivers])
        return VIMLocalized(@"express.milestone.drivers", @"Drivers");
    if([stepID isEqualToString:VIMExpressStepEnablingAero])
        return VIMLocalized(@"express.milestone.aero", @"Aero");
    if([stepID isEqualToString:VIMExpressStepReady])
        return VIMLocalized(@"express.milestone.ready", @"Ready");
    return @"";
}

- (NSString *)expressLocalizedRestartSummaryForSubstatus:(nullable NSString *)substatus {
    NSString *s=substatus?:@"";
    if([s rangeOfString:@"update" options:NSCaseInsensitiveSearch].location!=NSNotFound)
        return VIMLocalized(@"express.status.restarting-updates", @"Restarting to apply Windows updates…");
    if([s rangeOfString:@"driver" options:NSCaseInsensitiveSearch].location!=NSNotFound||
       [s rangeOfString:@"display" options:NSCaseInsensitiveSearch].location!=NSNotFound)
        return VIMLocalized(@"express.status.restarting-drivers", @"Restarting to activate graphics driver…");
    return VIMLocalized(@"express.overlay.scrim.restarting", @"Restarting Windows…");
}

- (NSString *)expressLocalizedStatusSummary {
    VIMExpressInstallState *st=self.expressState;
    if(!st)return @"";
    NSString *phase=st.phase?:@"";
    NSString *sub=st.substatus?:@"";
    if([phase isEqualToString:VIMExpressPhaseError])
        return st.lastError.length?st.lastError:VIMLocalized(@"express.status.error", @"Setup encountered an error.");
    if(st.inRebootTransition||self.expressPendingRebootScrim)
        return [self expressLocalizedRestartSummaryForSubstatus:sub];
    if([phase isEqualToString:VIMExpressPhaseBootingInstaller])
        return VIMLocalized(@"express.status.booting-windows", @"Starting Windows Setup…");
    if([phase isEqualToString:VIMExpressPhaseInstallingWindows])
        return VIMLocalized(@"express.status.installing-windows-files", @"Installing Windows files…");
    if([phase isEqualToString:VIMExpressPhaseSpecialize]||[phase isEqualToString:VIMExpressPhaseOOBE])
        return VIMLocalized(@"express.status.configuring", @"Configuring Windows…");
    if([phase isEqualToString:VIMExpressPhaseInstallingUpdates]) {
        if(st.stepIndex>0&&st.totalSteps>0&&sub.length) {
            return [NSString stringWithFormat:VIMLocalized(@"express.status.updating-kb", @"Installing Windows update %2$ld of %3$ld (%1$@)…"),
                    sub,(long)st.stepIndex,(long)st.totalSteps];
        }
        if(st.stepIndex>0&&st.totalSteps>0) {
            return [NSString stringWithFormat:VIMLocalized(@"express.status.updating-count", @"Installing Windows update %ld of %ld…"),
                    (long)st.stepIndex,(long)st.totalSteps];
        }
        if(st.totalSteps>0||[sub rangeOfString:@"Preparing" options:NSCaseInsensitiveSearch].location!=NSNotFound) {
            return VIMLocalized(@"express.status.updating-preparing", @"Preparing Windows updates…");
        }
        return VIMLocalized(@"express.status.updating", @"Installing updates…");
    }
    if([phase isEqualToString:VIMExpressPhaseInstallingDrivers]) {
        if([sub rangeOfString:@"Preparing" options:NSCaseInsensitiveSearch].location!=NSNotFound)
            return VIMLocalized(@"express.status.drivers-preparing", @"Preparing graphics driver & Guest Tools…");
        return VIMLocalized(@"express.status.installing-drivers-tools", @"Installing drivers & Guest Tools…");
    }
    if([phase isEqualToString:VIMExpressPhaseEnablingAero]) {
        if([sub rangeOfString:@"Preparing" options:NSCaseInsensitiveSearch].location!=NSNotFound)
            return VIMLocalized(@"express.status.aero-preparing", @"Preparing Aero Glass setup…");
        return VIMLocalized(@"express.status.enabling-aero-glass", @"Checking graphics & enabling Aero Glass…");
    }
    if([phase isEqualToString:VIMExpressPhaseReady])
        return VIMLocalized(@"express.status.finalizing", @"Finishing Windows setup…");
    return @"";
}

- (void)refreshExpressOverlayUI {
    VIMExpressOverlayView *overlay=self.expressOverlayView;
    VIMExpressInstallState *st=self.expressState;
    if(!overlay||!st)return;

    NSString *osTitle=VIMSystemTitleForGuest(self.machine.guest)?:@"Windows";
    overlay.headingText=[NSString stringWithFormat:VIMLocalized(@"express.overlay.heading.named", @"Setting up %@"),osTitle];
    overlay.statusText=[self expressLocalizedStatusSummary];
    if(st.inRebootTransition||self.expressPendingRebootScrim) {
        overlay.scrimText=[self expressLocalizedRestartSummaryForSubstatus:st.substatus];
    }

    NSMutableArray<VIMExpressOverlayStep *> *uiSteps=[NSMutableArray array];
    for(VIMExpressStepItem *item in st.timelineSteps) {
        [uiSteps addObject:[VIMExpressOverlayStep stepWithIdentifier:item.stepID
                                                               title:[self expressLocalizedStepTitleForID:item.stepID]
                                                      milestoneTitle:[self expressLocalizedMilestoneTitleForID:item.stepID]
                                                   milestoneProgress:item.progressAnchor
                                                              status:item.status]];
    }
    overlay.steps=uiSteps;
    overlay.progress=st.highWaterProgress;
    overlay.elapsedSeconds=st.accumulatedActiveSeconds;

    if(st.hasError) {
        overlay.attentionIsError=YES;
        overlay.attentionText=st.lastError.length?st.lastError:VIMLocalized(@"express.attention.error-generic", @"Windows setup reported an error. Click Take Over Manually to check.");
        overlay.showLogButtonVisible=YES;
        overlay.attentionVisible=YES;
    } else if(st.isStalled) {
        overlay.attentionIsError=NO;
        if([st.stallReason isEqualToString:VIMExpressStallReasonBootTimeout]) {
            overlay.attentionText=VIMLocalized(@"express.attention.boot-timeout", @"Setup is taking longer than expected. Click Take Over Manually to check.");
        } else {
            overlay.attentionText=VIMLocalized(@"express.attention.stall", @"Setup may be waiting for input. Click Take Over Manually to check.");
        }
        overlay.showLogButtonVisible=NO;
        overlay.attentionVisible=YES;
    } else {
        overlay.attentionVisible=NO;
        overlay.showLogButtonVisible=NO;
    }
}

- (void)startExpressMonitoring {
    [self.expressTickTimer invalidate];
    self.expressTickTimer=nil;
    if(!self.expressState.isActive)return;
    NSTimeInterval now=NSProcessInfo.processInfo.systemUptime;
    self.expressLastTickUptime=now;
    self.expressLastSaveUptime=now;
    self.expressLastStallCheckUptime=now;
    self.expressBootStartedUptime=now;
    self.expressLastVisualChangeUptime=now;
    self.expressLastDiskActivityUptime=now;
    self.expressLastCDActivityUptime=now;
    self.expressLastCDOrDiskActivityUptime=now;
    self.expressLastCPUSampleUptime=0;
    self.expressLastCPUNanos=0;
    self.expressLastCPUCoreFrac=-1.0;
    self.expressLastCPUActiveUptime=now;
    self.expressLastCPULowActiveUptime=now;
    self.expressVisualFreezePaused=!self.displayView.windowVisiblyPresented;
    if([self.expressState.phase isEqualToString:VIMExpressPhaseEnablingAero]) {
        self.expressAeroPhaseStartedUptime=now;
    }
    [self updateInstallationActivity];
    [self startExpressOVMFCDKeyInjectionIfNeeded];
    __weak VIMSession *weakSelf=self;
    self.expressTickTimer=[NSTimer scheduledTimerWithTimeInterval:1.0 repeats:YES block:^(NSTimer *timer){
        (void)timer;
        [weakSelf expressMonitorTick];
    }];
}

- (void)startExpressOVMFCDKeyInjectionIfNeeded {
    [self stopExpressOVMFCDKeyInjection];
    VIMExpressInstallState *st=self.expressState;
    if(!self.machine.windowsGuest||!self.task.running||!self.control||self.bootToFirmwareOnStart)return;
    if(![self.launchedWindowsFirmware hasPrefix:@"ovmf-"])return;
    if(!st||!st.isActive||st.manualTakeover||st.rebootCount>0||st.inRebootTransition)return;
    if(![st.phase isEqualToString:VIMExpressPhaseBootingInstaller])return;

    // Retail Win8/8.1/10 UEFI ISOs embed cdboot.efi ("Press any key to boot from CD or DVD...")
    // with a ~5s timeout even on a blank disk. Pulse Space via QMP while Express Overlay locks
    // user input so OVMF never drops to Shell>, stopping as soon as boot.wim starts reading.
    self.expressOVMFCDKeyTicks=0;
    if(self.log)[self.log writeData:[@"\n[ChimeraVM] OVMF Express first boot: arming cdboot.efi Space key pulse\n" dataUsingEncoding:NSUTF8StringEncoding]];
    __weak VIMSession *weakSelf=self;
    NSDate *firstFire=[NSDate dateWithTimeIntervalSinceNow:1.5];
    self.expressOVMFCDKeyTimer=[[NSTimer alloc] initWithFireDate:firstFire interval:1.0 repeats:YES block:^(NSTimer *timer){
        (void)timer;
        [weakSelf expressOVMFCDKeyTick];
    }];
    [NSRunLoop.mainRunLoop addTimer:self.expressOVMFCDKeyTimer forMode:NSRunLoopCommonModes];
}

- (void)expressOVMFCDKeyTick {
    VIMExpressInstallState *st=self.expressState;
    if(!self.task.running||!self.control||self.windowsAgent.isConnected||
       !st||!st.isActive||st.manualTakeover||st.rebootCount>0||st.inRebootTransition||
       ![st.phase isEqualToString:VIMExpressPhaseBootingInstaller]||
       self.expressLastCDReadBytes>=(16ULL*1024ULL*1024ULL)||
       self.expressOVMFCDKeyTicks>=20) {
        [self stopExpressOVMFCDKeyInjection];
        return;
    }
    if(self.isPaused)return;
    self.expressOVMFCDKeyTicks++;
    [self.control execute:@"send-key" arguments:@{@"keys":@[@{@"type":@"qcode",@"data":@"spc"}],@"hold-time":@40} completion:^(id result,NSError *error){
        (void)result;(void)error;
    }];
}

- (void)stopExpressOVMFCDKeyInjection {
    [self.expressOVMFCDKeyTimer invalidate];
    self.expressOVMFCDKeyTimer=nil;
    self.expressOVMFCDKeyTicks=0;
}

- (void)handleExpressWindowVisibilityChanged:(BOOL)visible {
    NSTimeInterval now=NSProcessInfo.processInfo.systemUptime;
    if(!visible) {
        self.expressVisualFreezePaused=YES;
    } else {
        self.expressVisualFreezePaused=NO;
        self.expressLastVisualChangeUptime=now;
    }
}

- (void)expressMonitorTick {
    if(!self.task.running||!self.expressState||!self.expressState.isActive) {
        [self.expressTickTimer invalidate];
        self.expressTickTimer=nil;
        return;
    }
    NSTimeInterval now=NSProcessInfo.processInfo.systemUptime;
    NSTimeInterval dt=MAX(0.0,MIN(5.0,now-self.expressLastTickUptime));
    self.expressLastTickUptime=now;
    if(self.isPaused) {
        // Shift activity baselines while paused so pausing never eats into stall timers.
        self.expressBootStartedUptime+=dt;
        self.expressLastVisualChangeUptime+=dt;
        self.expressLastDiskActivityUptime+=dt;
        self.expressLastCDActivityUptime+=dt;
        self.expressLastCDOrDiskActivityUptime+=dt;
        self.expressLastCPUActiveUptime+=dt;
        self.expressLastCPULowActiveUptime+=dt;
        if(self.expressAeroPhaseStartedUptime>0)self.expressAeroPhaseStartedUptime+=dt;
        return;
    }
    [self.expressState accumulateActiveSeconds:dt];
    if(self.expressOverlayView) {
        self.expressOverlayView.elapsedSeconds=self.expressState.accumulatedActiveSeconds;
    }
    if((now-self.expressLastSaveUptime)>=15.0) {
        self.expressLastSaveUptime=now;
        [self.expressState saveWithError:nil];
    }
    if((now-self.expressLastStallCheckUptime)>=5.0) {
        self.expressLastStallCheckUptime=now;
        [self runExpressStallAndArchChecksAtUptime:now];
    }
}

- (void)runExpressStallAndArchChecksAtUptime:(NSTimeInterval)now {
    VIMExpressInstallState *st=self.expressState;
    if(!st||!st.isActive||!self.task.running||self.isPaused||self.expressPendingRebootScrim||!self.control)return;

    // Occluded/background window fix: Metal pauses presentation while occluded (completedFrames == 0),
    // so framePresentedObserver will not fire until un-occluded. Once the replacement QEMU has been
    // running >= 15s (not an exiting reboot), clear logical inRebootTransition so background I/O,
    // phase updates, stall detection, and the 360s Aero watchdog stay active; keep preview scrim
    // visible until frame 1 actually paints on screen.
    if(st.inRebootTransition&&(now-self.expressBootStartedUptime)>=15.0) {
        [st noteFirstPostRebootFrameDisplayed];
        [st saveWithError:nil];
        [self refreshExpressOverlayUI];
    }
    if(st.inRebootTransition)return;

    // 1. Host 6-minute Aero Glass watchdog (never deadlock if WinSAT hangs)
    if([st.phase isEqualToString:VIMExpressPhaseEnablingAero]&&
       self.expressAeroPhaseStartedUptime>0&&(now-self.expressAeroPhaseStartedUptime)>=360.0) {
        if(!self.expressReadyTransitionStarted) {
            if(self.log)[self.log writeData:[@"\n[ChimeraVM] Express Aero check timed out after 360s; completing with fallback.\n" dataUsingEncoding:NSUTF8StringEncoding]];
            [self beginExpressReadyTransitionWithAeroFallback:YES aeroEnabled:NO];
        }
        return;
    }

    // 2. Detect WinPE boot via QMP ArchProbe during booting_installer
    if([st.phase isEqualToString:VIMExpressPhaseBootingInstaller]&&
       !self.expressArchDetectedThisBoot&&!self.expressArchProbeInFlight) {
        self.expressArchProbeInFlight=YES;
        __weak VIMSession *weakSelf=self;
        VIMProbeWindowsArchitecture(self.control,^(NSString *arch){
            VIMSession *s=weakSelf;
            if(!s)return;
            s.expressArchProbeInFlight=NO;
            if(arch.length>0&&s.expressState.isActive) {
                s.expressArchDetectedThisBoot=YES;
                [s stopExpressOVMFCDKeyInjection];
                [s.expressState noteGuestArchitectureDetected];
                [s.expressState saveWithError:nil];
                [s refreshExpressOverlayUI];
            }
        });
    }

    if(!st.allowsWinPEStallDetection)return;

    // 3. Signal A: QEMU process-tree CPU core utilization over the 5s window
    uint64_t cpuNanos=0;
    if(VIMSampleProcessTreeCPUAndFootprint(self.task.processIdentifier,&cpuNanos,NULL)) {
        if(self.expressLastCPUSampleUptime>0&&now>self.expressLastCPUSampleUptime&&cpuNanos>=self.expressLastCPUNanos) {
            double sampleDt=now-self.expressLastCPUSampleUptime;
            double coreFrac=((double)(cpuNanos-self.expressLastCPUNanos))/(sampleDt*1e9);
            self.expressLastCPUCoreFrac=coreFrac;
            if(coreFrac>=0.15) {
                self.expressLastCPUActiveUptime=now;
                if([st clearStallReasonIfActive])[self refreshExpressOverlayUI];
            }
            if(coreFrac>=0.10) {
                self.expressLastCPULowActiveUptime=now;
            }
        } else {
            self.expressLastCPUActiveUptime=now;
            self.expressLastCPULowActiveUptime=now;
        }
        self.expressLastCPUNanos=cpuNanos;
        self.expressLastCPUSampleUptime=now;
    }

    // 4. Signals B & C: QMP blockstats (system disk wr/rd + cdrom rd) — also drives
    //    booting_installer -> installing_windows transition and smooth WinPE progress
    if(!self.expressBlockStatsInFlight) {
        self.expressBlockStatsInFlight=YES;
        __weak VIMSession *weakSelf=self;
        [self.control execute:@"query-blockstats" arguments:@{} completion:^(id result,NSError *error){
            VIMSession *s=weakSelf;
            if(!s)return;
            s.expressBlockStatsInFlight=NO;
            if(error||![result isKindOfClass:NSArray.class]||!s.expressState.isActive)return;
            uint64_t systemWr=0,systemRd=0,fallbackWr=0,fallbackRd=0,cdRd=0;
            BOOL foundSystem=NO;
            for(id entryObj in (NSArray *)result) {
                if(![entryObj isKindOfClass:NSDictionary.class])continue;
                NSDictionary *entry=entryObj;
                NSString *dev=[entry[@"device"] isKindOfClass:NSString.class]?entry[@"device"]:@"";
                NSString *qdev=[entry[@"qdev"] isKindOfClass:NSString.class]?entry[@"qdev"]:@"";
                NSDictionary *stats=[entry[@"stats"] isKindOfClass:NSDictionary.class]?entry[@"stats"]:nil;
                if(!stats)continue;
                uint64_t wr=[stats[@"wr_bytes"] unsignedLongLongValue];
                uint64_t rd=[stats[@"rd_bytes"] unsignedLongLongValue];
                if([dev isEqualToString:@"system"]||
                   [qdev rangeOfString:@"system" options:NSCaseInsensitiveSearch].location!=NSNotFound) {
                    foundSystem=YES;
                    systemWr=wr;
                    systemRd=rd;
                } else if([dev rangeOfString:@"cdrom" options:NSCaseInsensitiveSearch].location!=NSNotFound||
                          [qdev rangeOfString:@"cdrom" options:NSCaseInsensitiveSearch].location!=NSNotFound) {
                    cdRd+=rd;
                } else if([dev rangeOfString:@"express" options:NSCaseInsensitiveSearch].location==NSNotFound&&
                          [dev rangeOfString:@"floppy" options:NSCaseInsensitiveSearch].location==NSNotFound&&
                          [qdev rangeOfString:@"express" options:NSCaseInsensitiveSearch].location==NSNotFound&&
                          [qdev rangeOfString:@"floppy" options:NSCaseInsensitiveSearch].location==NSNotFound) {
                    fallbackWr+=wr;
                    fallbackRd+=rd;
                }
            }
            uint64_t effectiveWr=foundSystem?systemWr:fallbackWr;
            uint64_t effectiveRd=foundSystem?systemRd:fallbackRd;
            uint64_t totalIO=effectiveWr+effectiveRd+cdRd;
            NSTimeInterval t=NSProcessInfo.processInfo.systemUptime;

            if(cdRd>=(16ULL*1024ULL*1024ULL)) {
                [s stopExpressOVMFCDKeyInjection];
            }
            if([s.expressState noteInstallerIOActivitySystemWriteBytes:effectiveWr cdromReadBytes:cdRd]) {
                [s stopExpressOVMFCDKeyInjection];
                [s.expressState saveWithError:nil];
                [s refreshExpressOverlayUI];
            }

            if(!s.expressHasBlockBaseline) {
                s.expressHasBlockBaseline=YES;
                s.expressLastSystemWriteBytes=effectiveWr;
                s.expressLastSystemReadBytes=effectiveRd;
                s.expressLastCDReadBytes=cdRd;
                s.expressLastTotalIOBytes=totalIO;
                s.expressLastDiskActivityUptime=t;
                s.expressLastCDActivityUptime=t;
                s.expressLastCDOrDiskActivityUptime=t;
            } else {
                uint64_t wrDelta=(effectiveWr>=s.expressLastSystemWriteBytes)?(effectiveWr-s.expressLastSystemWriteBytes):effectiveWr;
                uint64_t rdDelta=(effectiveRd>=s.expressLastSystemReadBytes)?(effectiveRd-s.expressLastSystemReadBytes):effectiveRd;
                uint64_t cdDelta=(cdRd>=s.expressLastCDReadBytes)?(cdRd-s.expressLastCDReadBytes):cdRd;
                BOOL ioActive=NO;
                if(wrDelta>=(256ULL*1024ULL)||rdDelta>=(1024ULL*1024ULL)) {
                    s.expressLastSystemWriteBytes=effectiveWr;
                    s.expressLastSystemReadBytes=effectiveRd;
                    s.expressLastDiskActivityUptime=t;
                    ioActive=YES;
                }
                if(cdDelta>=(256ULL*1024ULL)) {
                    s.expressLastCDReadBytes=cdRd;
                    s.expressLastCDActivityUptime=t;
                    ioActive=YES;
                }
                if(totalIO!=s.expressLastTotalIOBytes) {
                    s.expressLastTotalIOBytes=totalIO;
                    s.expressLastCDOrDiskActivityUptime=t;
                }
                if(ioActive&&[s.expressState clearStallReasonIfActive]) {
                    [s refreshExpressOverlayUI];
                }
            }
            [s evaluateExpressStallConditionsAtUptime:t];
        }];
    }

    if(!st.shouldShowOverlay)return;

    // 5. Signal D: 64x36 framebuffer luma hash (strictly paused while occluded/minimized, P1-3)
    if(self.displayView.windowVisiblyPresented&&!self.expressVisualFreezePaused&&!self.displayView.displaySleeping) {
        __weak VIMSession *weakSelf=self;
        [self.displayView sampleVisualHashWithCompletion:^(uint64_t hash,BOOL valid){
            VIMSession *s=weakSelf;
            if(!s||!valid||!s.expressState.isActive)return;
            NSTimeInterval t=NSProcessInfo.processInfo.systemUptime;
            if(!s.expressVisualHashValid||s.expressLastVisualHash!=hash) {
                s.expressVisualHashValid=YES;
                s.expressLastVisualHash=hash;
                s.expressLastVisualChangeUptime=t;
                if([s.expressState clearStallReasonIfActive]) {
                    [s refreshExpressOverlayUI];
                }
            }
            [s evaluateExpressStallConditionsAtUptime:t];
        }];
    }
}

- (void)evaluateExpressStallConditionsAtUptime:(NSTimeInterval)now {
    VIMExpressInstallState *st=self.expressState;
    if(!st||!st.isActive||!st.shouldShowOverlay||!st.allowsWinPEStallDetection||
       st.hasError||st.inRebootTransition||self.expressPendingRebootScrim)return;
    // Wait until both blockstats and CPU baselines exist before ever surfacing a stall.
    if(!self.expressHasBlockBaseline||self.expressLastCPUCoreFrac<0.0)return;

    if([st.phase isEqualToString:VIMExpressPhaseBootingInstaller]) {
        // Strict no-false-positive rule: only fire BootTimeout after >= 90s when
        // disk I/O == 0, CD-ROM I/O == 0, guest CPU < 10%, AND screen is static (or black).
        NSTimeInterval bootAge=now-self.expressBootStartedUptime;
        BOOL ioSilent=(now-self.expressLastCDOrDiskActivityUptime)>=90.0;
        BOOL cpuSilent=(now-self.expressLastCPULowActiveUptime)>=90.0;
        BOOL screenStatic=(self.displayView.completedFrames==0)||
            (self.displayView.windowVisiblyPresented&&!self.expressVisualFreezePaused&&
             self.expressVisualHashValid&&(now-self.expressLastVisualChangeUptime)>=90.0);
        if(bootAge>=90.0&&ioSilent&&cpuSilent&&screenStatic&&!st.isStalled) {
            st.stallReason=VIMExpressStallReasonBootTimeout;
            [self refreshExpressOverlayUI];
        }
        return;
    }

    // WinPE / OOBE freeze: strict ALL-4-signals-simultaneously-idle >= 150s rule:
    //   1. Visible screen pixels unchanged >= 150s (never fires when occluded/minimized)
    //   2. System disk I/O (< 256 KiB write & < 1 MiB read) idle >= 150s
    //   3. CD-ROM reads (< 256 KiB) idle >= 150s
    //   4. Guest CPU < 15% of 1 core continuously >= 150s
    if(self.displayView.windowVisiblyPresented&&!self.expressVisualFreezePaused&&
       self.expressVisualHashValid) {
        BOOL visuallyFrozen=(now-self.expressLastVisualChangeUptime)>=150.0;
        BOOL diskIdle=(now-self.expressLastDiskActivityUptime)>=150.0;
        BOOL cdIdle=(now-self.expressLastCDActivityUptime)>=150.0;
        BOOL cpuIdle=(now-self.expressLastCPUActiveUptime)>=150.0;
        if(visuallyFrozen&&diskIdle&&cdIdle&&cpuIdle&&!st.isStalled) {
            st.stallReason=VIMExpressStallReasonWinPEFreeze;
            [self refreshExpressOverlayUI];
        }
    }
}

- (void)handleIncomingExpressEvent:(NSDictionary<NSString *, id> *)event {
    if(!self.expressState||!self.expressState.isActive)return;
    [self stopExpressOVMFCDKeyInjection];
    NSString *rawPhase=[event[@"phase"] isKindOfClass:NSString.class]?event[@"phase"]:@"";
    [self.expressState applyGuestExpressEvent:event];
    if([rawPhase isEqualToString:VIMExpressPhaseRebooting]) {
        self.expressPendingRebootScrim=YES;
        if(self.expressOverlayView) {
            self.expressOverlayView.scrimText=[self expressLocalizedRestartSummaryForSubstatus:self.expressState.substatus];
            self.expressOverlayView.scrimVisible=YES;
        }
    } else if(rawPhase.length>0) {
        self.expressPendingRebootScrim=NO;
        if(self.expressState.inRebootTransition)[self.expressState noteFirstPostRebootFrameDisplayed];
        if(!self.displayView.displaySleeping&&self.displayView.completedFrames>0&&self.expressOverlayView.scrimVisible) {
            self.expressOverlayView.scrimVisible=NO;
        }
    }
    [self.expressState saveWithError:nil];
    if([self.expressState.phase isEqualToString:VIMExpressPhaseEnablingAero]&&self.expressAeroPhaseStartedUptime<=0) {
        self.expressAeroPhaseStartedUptime=NSProcessInfo.processInfo.systemUptime;
    }
    [self refreshExpressOverlayUI];
    // P0-1: Purge State/express-setup.iso strictly after local post-install.cmd confirms staged=true
    if(self.expressState.isoStagedOnGuest&&!self.expressEarlyMediaPurgeInFlight&&
       (self.expressSetupISOAttached||self.machine.configuration[@"ExpressSetupISO"]!=nil)) {
        [self purgeStagedExpressSetupISOEarly];
    }
    if([rawPhase isEqualToString:VIMExpressPhaseReady]&&self.windowsAgent.isConnected) {
        [self handleExpressAgentStatusUpdate];
    }
}

- (void)purgeStagedExpressSetupISOEarly {
    if(self.expressEarlyMediaPurgeInFlight)return;
    self.expressEarlyMediaPurgeInFlight=YES;
    __weak VIMSession *weakSelf=self;
    void (^retireOnHost)(void)=^{
        VIMSession *s=weakSelf;
        if(!s)return;
        s.expressEarlyMediaPurgeInFlight=NO;
        NSError *retireErr=nil;
        if([s.machine retireWindowsExpressMedia:&retireErr]) {
            if(s.log)[s.log writeData:[@"\n[ChimeraVM] Guest staged Express files locally; purged State/express-setup.iso.\n" dataUsingEncoding:NSUTF8StringEncoding]];
        } else if(retireErr&&s.log) {
            [s.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] Express media early purge deferred: %@\n",retireErr.localizedDescription] dataUsingEncoding:NSUTF8StringEncoding]];
        }
    };
    if(self.expressSetupISOAttached&&self.control) {
        self.expressSetupISOAttached=NO;
        [self.control execute:@"eject" arguments:@{@"id":@"express-setup-device",@"force":@YES} completion:^(id ignored,NSError *ejectErr){
            (void)ignored;(void)ejectErr;
            retireOnHost();
        }];
    } else {
        retireOnHost();
    }
}

- (void)handleExpressAgentStatusUpdate {
    VIMExpressInstallState *st=self.expressState;
    if(!st||!st.isActive||self.expressReadyTransitionStarted||!self.task.running||!self.windowsAgent.isConnected)return;

    if(self.windowsAgent.guestExpressTelemetry) {
        [self.expressInstallCleanupTimer invalidate];
        self.expressInstallCleanupTimer=nil;
        // Ignore stale persisted "rebooting" in polled status after guest reboot; live reboots
        // are caught by handleIncomingExpressEvent: and QMP SHUTDOWN guest-reset.
        NSString *statusPhase=[self.windowsAgent.guestExpressPhase isEqualToString:VIMExpressPhaseRebooting]
            ?nil:self.windowsAgent.guestExpressPhase;
        [st applyGuestAgentStatusPhase:statusPhase
                                detail:self.windowsAgent.guestExpressDetail
                                  step:self.windowsAgent.guestExpressStep
                            totalSteps:self.windowsAgent.guestExpressTotalSteps
                              complete:self.windowsAgent.guestExpressComplete
                                 error:self.windowsAgent.guestExpressError];
        if(statusPhase.length>0||self.windowsAgent.guestExpressComplete) {
            self.expressPendingRebootScrim=NO;
            if(st.inRebootTransition)[st noteFirstPostRebootFrameDisplayed];
            if(!self.displayView.displaySleeping&&self.displayView.completedFrames>0&&self.expressOverlayView.scrimVisible) {
                self.expressOverlayView.scrimVisible=NO;
            }
        }
        [st saveWithError:nil];
        if([st.phase isEqualToString:VIMExpressPhaseEnablingAero]&&self.expressAeroPhaseStartedUptime<=0) {
            self.expressAeroPhaseStartedUptime=NSProcessInfo.processInfo.systemUptime;
        }
        [self refreshExpressOverlayUI];

        NSString *aeroStatus=self.windowsAgent.guestAeroStatus?:@"";
        BOOL aeroDone=!st.expectsAero||
            self.windowsAgent.guestAeroEnabled||
            [aeroStatus isEqualToString:@"unavailable"]||
            [aeroStatus isEqualToString:@"skipped"]||
            st.aeroFallback;
        if(self.windowsAgent.guestExpressComplete&&aeroDone) {
            BOOL aeroFallback=st.expectsAero&&!self.windowsAgent.guestAeroEnabled&&![aeroStatus isEqualToString:@"skipped"];
            if(self.windowsAgent.guestDesktopReady) {
                [self.expressLogonCompleteGraceTimer invalidate];
                self.expressLogonCompleteGraceTimer=nil;
                [self beginExpressReadyTransitionWithAeroFallback:aeroFallback aeroEnabled:self.windowsAgent.guestAeroEnabled];
            } else if(!self.expressLogonCompleteGraceTimer) {
                // Prevent permanent Express Overlay lockout when setup finalized before a reboot/shutdown
                // and Windows is now waiting at the password logon screen (e.g. --no-auto-logon / locked desktop).
                NSTimeInterval grace=(!st.keepAutoLogon)?5.0:15.0;
                __weak VIMSession *weakSelf=self;
                self.expressLogonCompleteGraceTimer=[NSTimer scheduledTimerWithTimeInterval:grace repeats:NO block:^(NSTimer *timer){
                    (void)timer;
                    VIMSession *live=weakSelf;
                    if(!live)return;
                    live.expressLogonCompleteGraceTimer=nil;
                    if(!live.task.running||!live.windowsAgent.isConnected||!live.expressState.isActive||live.expressReadyTransitionStarted)return;
                    if(!live.windowsAgent.guestExpressComplete)return;
                    NSString *curAero=live.windowsAgent.guestAeroStatus?:@"";
                    BOOL curFallback=live.expressState.expectsAero&&!live.windowsAgent.guestAeroEnabled&&![curAero isEqualToString:@"skipped"];
                    [live beginExpressReadyTransitionWithAeroFallback:curFallback aeroEnabled:live.windowsAgent.guestAeroEnabled];
                }];
            }
        } else if(self.expressLogonCompleteGraceTimer) {
            [self.expressLogonCompleteGraceTimer invalidate];
            self.expressLogonCompleteGraceTimer=nil;
        }
        return;
    }

    // Legacy tools ISO fallback (agent lacks expressTelemetry): 15s idle timer
    BOOL installerRunning=self.windowsAgent.guestInstallerRunning;
    if(installerRunning||self.windowsAgent.guestUpdatesPending) {
        [self.expressInstallCleanupTimer invalidate];
        self.expressInstallCleanupTimer=nil;
    } else if(!self.expressInstallCleanupTimer&&!self.expressReadyTransitionStarted) {
        __weak VIMSession *weakSelf=self;
        self.expressInstallCleanupTimer=[NSTimer scheduledTimerWithTimeInterval:15.0 repeats:NO block:^(NSTimer *timer){
            (void)timer;
            VIMSession *live=weakSelf;
            if(!live||!live.task.running||!live.windowsAgent.isConnected||!live.expressState.isActive||live.expressReadyTransitionStarted)return;
            if(live.windowsAgent.guestInstallerRunning||live.windowsAgent.guestUpdatesPending)return;
            [live beginExpressReadyTransitionWithAeroFallback:NO aeroEnabled:NO];
        }];
    }
}

- (void)beginExpressReadyTransitionWithAeroFallback:(BOOL)aeroFallback aeroEnabled:(BOOL)aeroEnabled {
    (void)aeroEnabled;
    if(self.expressReadyTransitionStarted||!self.expressState)return;
    self.expressReadyTransitionStarted=YES;
    [self.expressTickTimer invalidate];self.expressTickTimer=nil;
    [self stopExpressOVMFCDKeyInjection];
    [self.expressInstallCleanupTimer invalidate];self.expressInstallCleanupTimer=nil;
    [self.expressLogonCompleteGraceTimer invalidate];self.expressLogonCompleteGraceTimer=nil;

    BOOL wasManual=self.expressState.manualTakeover;
    NSString *originalISO=self.expressState.originalInstallerISO;

    [self.expressState markReadyWithAeroFallback:aeroFallback];
    [self.expressState saveWithError:nil];
    [self refreshExpressOverlayUI];

    if([self.launchedWindowsGPU isEqual:@"virtio-gpu"]&&self.dynamicResolutionEnabled) {
        self.lastRequestedSize=NSZeroSize;
        [self scheduleResize];
    }

    __weak VIMSession *weakSelf=self;
    void (^finishHostRetirement)(void)=^{
        VIMSession *s=weakSelf;
        if(!s)return;
        BOOL didEjectInstallerISO=NO;
        NSError *cleanupErr=nil;
        // P1-6: Guarded Slot 0 OS ISO auto-eject only on clean ready + canonical path match
        [s.machine completeWindowsExpressInstallAndEjectInstallerISOMatchingPath:originalISO
                                                            didEjectInstallerISO:&didEjectInstallerISO
                                                                           error:&cleanupErr];
        if(cleanupErr&&s.log) {
            [s.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] Express completion note: %@\n",cleanupErr.localizedDescription] dataUsingEncoding:NSUTF8StringEncoding]];
        } else if(s.log) {
            [s.log writeData:[@"\n[ChimeraVM] Express setup completed cleanly.\n" dataUsingEncoding:NSUTF8StringEncoding]];
        }
        if(didEjectInstallerISO&&s.control) {
            NSString *slot0Device=VIMImageSlotDevice(0,s.insertedMediaFormat);
            s.mediaChangePending=YES;
            s.insertedMediaPath=@"";
            s.insertedMediaFormat=nil;
            [s.control execute:@"eject" arguments:@{@"id":slot0Device,@"force":@YES} completion:^(id ignored,NSError *ejectErr){
                (void)ignored;(void)ejectErr;
                VIMSession *live=weakSelf;
                if(live)live.mediaChangePending=NO;
            }];
        }

        // Brief settle wait so scheduleResize lands cleanly before reveal
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW,(int64_t)(0.6*NSEC_PER_SEC)),dispatch_get_main_queue(),^{
            VIMSession *live=weakSelf;
            if(!live)return;
            live.expressState=nil;
            [live updateInstallationActivity];
            [NSNotificationCenter.defaultCenter postNotificationName:@"VIMLibraryChanged" object:nil];

            void (^postReveal)(void)=^{
                VIMSession *post=weakSelf;
                if(!post||!post.task.running)return;
                [post runDeferredPostReadyHostMaintenanceDidEjectInstallerISO:didEjectInstallerISO];
            };

            if(!wasManual&&live.expressOverlayView) {
                [live detachExpressOverlayAnimated:YES duration:0.35 completion:postReveal];
            } else {
                [live dismissWindowsBannerWithID:@"express-manual" invokeDismissBlock:NO];
                live.displayView.inputLocked=NO;
                postReveal();
            }
        });
    };

    if(self.expressSetupISOAttached&&self.control) {
        self.expressSetupISOAttached=NO;
        [self.control execute:@"eject" arguments:@{@"id":@"express-setup-device",@"force":@YES} completion:^(id ignored,NSError *err){
            (void)ignored;(void)err;
            finishHostRetirement();
        }];
    } else {
        finishHostRetirement();
    }
}

- (void)applyDeferredWindowsModernHTTPSCheck {
    if(!self.task.running||!self.windowsAgent.isConnected)return;
    if(!self.windowsAgent.guestInstallerRunning&&!self.windowsTLSFixAttempted&&!self.windowsTLSFixInFlight&&
       VIMGuestOSRequiresLegacyModernHTTPS(self.windowsAgent.guestOSVersion,self.windowsAgent.guestOS,self.machine.guest,self.machine.configuration)) {
        NSDictionary *editable=self.machine.editableConfiguration;
        id modernPref=editable[@"ModernHTTPSEnabled"];
        BOOL modernEnabled=modernPref?[modernPref boolValue]:YES;
        BOOL tlsEnabled=self.windowsAgent.guestTLS12RegistryEnabled||self.windowsAgent.guestTLS12Enabled;
        NSDictionary *bundled=[VIMSession bundledGuestToolsVersionInfo];
        NSString *bundledCertVer=[bundled[@"root_cert_bundle_version"] isKindOfClass:NSString.class]?bundled[@"root_cert_bundle_version"]:@"";
        NSString *guestCertVer=self.windowsAgent.guestRootCertBundleVersion?:@"";
        BOOL certsOutdated=(bundledCertVer.length>0&&![bundledCertVer isEqualToString:guestCertVer]);
        if(modernEnabled&&(!tlsEnabled||certsOutdated)) {
            [self applyWindowsModernHTTPSInteractive:NO window:self.window completion:nil];
        }
    }
}

- (void)runDeferredPostReadyHostMaintenanceDidEjectInstallerISO:(BOOL)didEject {
    if(!self.task.running||!self.windowsAgent.isConnected)return;
    if(!didEject)[self promptToEjectWindowsInstallerISOIfNeeded];
    [self syncWindowsGuestDPIIfNeeded];
    [self applyDeferredWindowsModernHTTPSCheck];
    [self evaluateVirtioFSStateAndBanners];
    if(!self.windowsToolsUpdateChecked&&!self.windowsAgent.guestInstallerRunning) {
        [self checkWindowsGuestToolsVersion];
    }
}

- (void)takeOverExpressInstallManually {
    if(!self.expressState||!self.expressState.isActive)return;
    [self stopExpressOVMFCDKeyInjection];
    self.expressState.manualTakeover=YES;
    self.expressState.stallReason=@"";
    [self.expressState saveWithError:nil];
    __weak VIMSession *weakSelf=self;
    [self detachExpressOverlayAnimated:YES duration:0.25 completion:^{
        VIMSession *s=weakSelf;
        if(!s||!s.expressState.isActive)return;
        [s showExpressManualControlBanner];
    }];
}

- (void)finishFloppyExpressInstall {
    if(!self.expressFloppyAttached||!self.task.running||self.expressInstallCleanupInFlight)return;
    self.expressInstallCleanupInFlight=YES;
    VIMQMPConnection *control=self.control;
    [control execute:@"eject" arguments:@{@"id":@"express-floppy-device",@"force":@YES} completion:^(id ignored,NSError *error){
        if(self.control!=control)return;
        self.expressInstallCleanupInFlight=NO;
        NSError *failure=error;
        if(!failure&&[self.machine completeWindowsExpressInstall:&failure]) {
            self.expressFloppyAttached=NO;
            self.expressInstallCleanupDone=YES;
            [self dismissWindowsBannerWithID:@"express-manual" invokeDismissBlock:NO];
            [self updateInstallationActivity];
            [NSNotificationCenter.defaultCenter postNotificationName:@"VIMLibraryChanged" object:nil];
        } else {
            if(failure)VIMPresentError(failure,self.window);
            [self showExpressManualControlBanner];
        }
    }];
}
- (void)showExpressManualControlBanner {
    if(!self.task.running||!self.window)return;
    __weak VIMSession *weakSelf=self;
    // NT 5.x uses a WINNT.SIF floppy and has no overlay or guaranteed resident agent.
    if(!self.expressState&&self.expressFloppyAttached&&self.machine.isWindowsExpressInstalling) {
        [self showWindowsBannerWithID:@"express-manual" priority:95 icon:@"opticaldisc"
                               title:VIMLocalized(@"express.floppy.title", @"Express Install")
                              detail:VIMLocalized(@"express.floppy.detail", @"After Windows setup finishes, eject the temporary answer disk.")
                        primaryTitle:VIMLocalized(@"express.floppy.eject", @"Eject Answer Disk")
                       primaryAction:^{[weakSelf finishFloppyExpressInstall];}
                      secondaryTitle:nil secondaryAction:nil dismissAction:nil];
        return;
    }
    if(!self.expressState.isActive||!self.expressState.manualTakeover)return;
    [self showWindowsBannerWithID:@"express-manual"
                         priority:95
                             icon:@"hand.raised.fill"
                            title:VIMLocalized(@"express.banner.manual.title", @"Manual Control")
                           detail:VIMLocalized(@"express.banner.manual.detail", @"Express Install continues in the background.")
                     primaryTitle:VIMLocalized(@"express.banner.manual.return", @"Return to Setup")
                    primaryAction:^{
                        [weakSelf returnToExpressOverlay];
                    }
                   secondaryTitle:VIMLocalized(@"express.banner.manual.end", @"End Express Mode")
                  secondaryAction:^{
                        [weakSelf endExpressModePermanently];
                    }
                    dismissAction:^{
                        [weakSelf endExpressModePermanently];
                    }];
}

- (void)returnToExpressOverlay {
    if(!self.expressState||!self.expressState.isActive)return;
    [self dismissWindowsBannerWithID:@"express-manual" invokeDismissBlock:NO];
    self.expressState.manualTakeover=NO;
    [self.expressState saveWithError:nil];
    [self attachExpressOverlayWithInitialScrim:NO];
}

- (void)endExpressModePermanently {
    if(!self.expressState||!self.expressState.isActive)return;
    NSAlert *alert=[NSAlert new];
    alert.messageText=VIMLocalized(@"express.end-confirm.title", @"End Express Mode?");
    alert.informativeText=VIMLocalized(@"express.end-confirm.detail", @"You will continue setting up Windows manually in this window.");
    [alert addButtonWithTitle:VIMLocalized(@"express.banner.manual.end", @"End Express Mode")];
    [alert addButtonWithTitle:VIMLocalized(@"common.cancel", @"Cancel")];
    __weak VIMSession *weakSelf=self;
    [alert beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        VIMSession *s=weakSelf;
        if(!s)return;
        if(response!=NSAlertFirstButtonReturn) {
            if(s.expressState.isActive&&s.expressState.manualTakeover)[s showExpressManualControlBanner];
            return;
        }
        [s.expressTickTimer invalidate];s.expressTickTimer=nil;
        [s.expressInstallCleanupTimer invalidate];s.expressInstallCleanupTimer=nil;
        [s.expressLogonCompleteGraceTimer invalidate];s.expressLogonCompleteGraceTimer=nil;
        void (^finalizeAbandon)(void)=^{
            VIMSession *live=weakSelf;
            if(!live)return;
            [live.machine abandonWindowsExpressInstallPurgeMedia:YES error:nil];
            live.expressState=nil;
            [live dismissWindowsBannerWithID:@"express-manual" invokeDismissBlock:NO];
            [live detachExpressOverlayAnimated:NO duration:0.0 completion:nil];
            live.displayView.inputLocked=NO;
            [live updateInstallationActivity];
            [NSNotificationCenter.defaultCenter postNotificationName:@"VIMLibraryChanged" object:nil];
            if(live.windowsAgent.isConnected)[live runDeferredPostReadyHostMaintenanceDidEjectInstallerISO:NO];
        };
        if(s.expressSetupISOAttached&&s.control) {
            s.expressSetupISOAttached=NO;
            [s.control execute:@"eject" arguments:@{@"id":@"express-setup-device",@"force":@YES} completion:^(id ignored,NSError *err){
                (void)ignored;(void)err;
                finalizeAbandon();
            }];
        } else {
            finalizeAbandon();
        }
    }];
}
@end

// The official x86 package is a standalone signed installer. Pin its
// content, then build a read-only optical image without executing guest code.
static BOOL VIMCreateWindowsToolsDisc(NSString *work,NSString *expected,NSError **error) {
    NSFileManager *fm=NSFileManager.defaultManager;
    NSString *content=[work stringByAppendingPathComponent:@"content"];
    NSString *exe=[work stringByAppendingPathComponent:@"download"];
    NSData *payload=[NSData dataWithContentsOfFile:exe options:NSDataReadingMappedIfSafe error:error];
    if(!payload)return NO;
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    if(payload.length>UINT32_MAX)return NO;
    CC_SHA256(payload.bytes,(CC_LONG)payload.length,digest);
    NSMutableString *hash=[NSMutableString string];
    for(unsigned i=0;i<sizeof(digest);i++)[hash appendFormat:@"%02x",digest[i]];
    if(![hash isEqual:expected]){
        if(error)*error=VIMSessionError(VIMLocalized(@"windows.tools.invalid", @"The VMware Tools installer failed verification."));
        return NO;
    }
    if(![fm createDirectoryAtPath:content withIntermediateDirectories:NO attributes:nil error:error]||
       ![fm moveItemAtPath:exe toPath:[content stringByAppendingPathComponent:@"setup.exe"] error:error]||
       ![@"[autorun]\r\nopen=setup.exe\r\nicon=setup.exe,0\r\n" writeToFile:[content stringByAppendingPathComponent:@"autorun.inf"]
           atomically:YES encoding:NSASCIIStringEncoding error:error])return NO;
    NSTask *task=[NSTask new];
    task.executableURL=[NSURL fileURLWithPath:@"/usr/bin/hdiutil"];
    task.arguments=@[@"makehybrid",@"-iso",@"-joliet",@"-default-volume-name",@"VMware Tools",
        @"-o",[work stringByAppendingPathComponent:@"tools.iso"],content];
    task.standardOutput=NSFileHandle.fileHandleWithNullDevice;
    if(![task launchAndReturnError:error])return NO;
    [task waitUntilExit];
    return task.terminationStatus==0;
}

@implementation VIMVMwareToolsDownloader
- (void)startWithURL:(NSURL *)url {
    dispatch_async(dispatch_get_main_queue(),^{
        [self showProgressSheet];
        NSURLSessionConfiguration *cfg=[NSURLSessionConfiguration defaultSessionConfiguration];
        cfg.timeoutIntervalForRequest=30;
        cfg.timeoutIntervalForResource=600;
        self.urlSession=[NSURLSession sessionWithConfiguration:cfg delegate:self delegateQueue:NSOperationQueue.mainQueue];
        self.downloadTask=[self.urlSession downloadTaskWithURL:url];
        [self.downloadTask resume];
    });
}
- (void)showProgressSheet {
    NSWindow *sheet=[[NSWindow alloc] initWithContentRect:NSMakeRect(0,0,400,126)
        styleMask:NSWindowStyleMaskTitled backing:NSBackingStoreBuffered defer:NO];
    sheet.releasedWhenClosed=NO;
    NSView *content=sheet.contentView;
    NSTextField *title=[NSTextField labelWithString:VIMLocalized(@"session.downloading-vmware-tools", @"Downloading VMware Tools…")];
    title.font=[NSFont systemFontOfSize:13 weight:NSFontWeightSemibold];
    title.frame=NSMakeRect(20,88,360,20);
    [content addSubview:title];
    self.statusLabel=[NSTextField labelWithString:self.destinationPath.lastPathComponent?:@""];
    self.statusLabel.font=[NSFont systemFontOfSize:11];
    self.statusLabel.textColor=NSColor.secondaryLabelColor;
    self.statusLabel.lineBreakMode=NSLineBreakByTruncatingMiddle;
    self.statusLabel.frame=NSMakeRect(20,66,360,16);
    [content addSubview:self.statusLabel];
    self.progressBar=[[NSProgressIndicator alloc] initWithFrame:NSMakeRect(20,44,360,16)];
    self.progressBar.style=NSProgressIndicatorStyleBar;
    self.progressBar.indeterminate=YES;
    [self.progressBar startAnimation:nil];
    [content addSubview:self.progressBar];
    NSButton *cancel=[NSButton buttonWithTitle:VIMLocalized(@"common.cancel", @"Cancel") target:self action:@selector(cancelDownload:)];
    cancel.frame=NSMakeRect(300,12,80,24);
    cancel.keyEquivalent=@"\033";
    [content addSubview:cancel];
    self.sheetWindow=sheet;
    if(self.parentWindow&&self.parentWindow.visible) {
        [self.parentWindow beginSheet:sheet completionHandler:nil];
    } else {
        [sheet center];
        [sheet makeKeyAndOrderFront:nil];
    }
}
- (void)cancelDownload:(id)sender {
    self.cancelled=YES;
    [self.downloadTask cancel];
    [self finishWithPath:nil error:nil];
}
- (void)finishWithPath:(NSString *_Nullable)path error:(NSError *_Nullable)error {
    if(self.finished)return;
    self.finished=YES;
    if(self.sheetWindow) {
        if(self.parentWindow&&self.sheetWindow.sheetParent==self.parentWindow)
            [self.parentWindow endSheet:self.sheetWindow];
        else
            [self.sheetWindow orderOut:nil];
        self.sheetWindow=nil;
    }
    [self.urlSession invalidateAndCancel];
    self.urlSession=nil;
    self.downloadTask=nil;
    if(self.downloadKey.length)[VIMActiveVMwareToolsDownloads() removeObject:self.downloadKey];
    void (^cb)(NSString *,NSError *)=self.completion;
    self.completion=nil;
    if(cb)cb(path,error);
}
- (void)URLSession:(NSURLSession *)session downloadTask:(NSURLSessionDownloadTask *)downloadTask
      didWriteData:(int64_t)bytesWritten totalBytesWritten:(int64_t)totalBytesWritten
totalBytesExpectedToWrite:(int64_t)totalBytesExpectedToWrite {
    if(self.cancelled||self.finished)return;
    NSString *done=[NSByteCountFormatter stringFromByteCount:totalBytesWritten countStyle:NSByteCountFormatterCountStyleFile];
    if(totalBytesExpectedToWrite>0) {
        if(self.progressBar.indeterminate) {
            [self.progressBar stopAnimation:nil];
            self.progressBar.indeterminate=NO;
            self.progressBar.minValue=0;
            self.progressBar.maxValue=100;
        }
        self.progressBar.doubleValue=100.0*(double)totalBytesWritten/(double)totalBytesExpectedToWrite;
        NSString *total=[NSByteCountFormatter stringFromByteCount:totalBytesExpectedToWrite countStyle:NSByteCountFormatterCountStyleFile];
        self.statusLabel.stringValue=[NSString stringWithFormat:@"%@ — %@ / %@",self.destinationPath.lastPathComponent,done,total];
    } else {
        self.statusLabel.stringValue=[NSString stringWithFormat:@"%@ — %@",self.destinationPath.lastPathComponent,done];
    }
}
- (void)URLSession:(NSURLSession *)session downloadTask:(NSURLSessionDownloadTask *)downloadTask
didFinishDownloadingToURL:(NSURL *)location {
    if(self.cancelled||self.finished)return;
    NSHTTPURLResponse *resp=[downloadTask.response isKindOfClass:NSHTTPURLResponse.class]?(NSHTTPURLResponse *)downloadTask.response:nil;
    if(resp&&resp.statusCode!=200) {
        [self finishWithPath:nil error:VIMSessionError([NSString stringWithFormat:
            VIMLocalized(@"session.vmware-tools-download-failed", @"Couldn’t download VMware Tools (%@). You can also place the ISO in ~/Downloads and try again."),
            [NSString stringWithFormat:@"HTTP %ld",(long)resp.statusCode]])];
        return;
    }
    NSFileManager *fm=NSFileManager.defaultManager;
    NSString *dir=self.destinationPath.stringByDeletingLastPathComponent;
    NSError *fsError=nil;
    if(![fm createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:&fsError]) {
        [self finishWithPath:nil error:fsError];
        return;
    }
    NSString *work=[dir stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
    NSString *path=[work stringByAppendingPathComponent:@"tools.iso"];
    NSString *download=self.installerSHA256?[work stringByAppendingPathComponent:@"download"]:path;
    if(![fm createDirectoryAtPath:work withIntermediateDirectories:NO attributes:@{NSFilePosixPermissions:@0700} error:&fsError]){
        [self finishWithPath:nil error:fsError];return;
    }
    if(![fm moveItemAtURL:location toURL:[NSURL fileURLWithPath:download] error:&fsError]) {
        [fm removeItemAtPath:work error:nil];
        [self finishWithPath:nil error:fsError];return;
    }
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
        NSError *problem=nil;
        BOOL ok=(!self.installerSHA256||VIMCreateWindowsToolsDisc(work,self.installerSHA256,&problem))&&
            VIMIsValidLocalISOFile(path)&&VIMOpticalImageFormat(path,&problem);
        dispatch_async(dispatch_get_main_queue(),^{
            NSError *failure=problem;
            if(!self.cancelled&&!self.finished&&ok &&
               rename(path.fileSystemRepresentation,self.destinationPath.fileSystemRepresentation)!=0)
                failure=[NSError errorWithDomain:NSPOSIXErrorDomain code:errno userInfo:nil];
            [fm removeItemAtPath:work error:nil];
            if(self.cancelled||self.finished)return;
            if(!ok||failure) {
                [self finishWithPath:nil error:failure?:VIMSessionError(VIMLocalized(@"windows.tools.invalid", @"The VMware Tools installer failed verification."))];
            } else [self finishWithPath:self.destinationPath.stringByResolvingSymlinksInPath error:nil];
        });
    });
}
- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task didCompleteWithError:(NSError *)error {
    if(self.cancelled||self.finished)return;
    if(error) {
        [self finishWithPath:nil error:VIMSessionError([NSString stringWithFormat:
            VIMLocalized(@"session.vmware-tools-download-failed", @"Couldn’t download VMware Tools (%@). You can also place the ISO in ~/Downloads and try again."),
            error.localizedDescription])];
    }
}
@end
