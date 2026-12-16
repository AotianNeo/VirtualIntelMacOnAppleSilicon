#import "VIMLocalization.h"
#import "VIMGuestFamilies.h"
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
#import "VIMAOTOptimizerController.h"
#import "VIMTier3SuggestionPopover.h"
#import "VIMGuestDiskScanner.h"
#import "VIMDiskMaintenance.h"
#import "VIMPlayButton.h"
#import "VIMAlerts.h"
#import "VIMDiscImage.h"
#import "VIMHostAudio.h"
#import "VIMNetworkDefaults.h"
#import "VIMNetworkClient.h"
#import "VIMClipboardBridge.h"
#import "VIMWindowGeometry.h"
#import "VIMVMwareToolsController.h"
#import "VIMWin11Unattend.h"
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
#include <libproc.h>
#include <mach/mach_time.h>
#include <math.h>
#include <stdlib.h>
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

static NSMutableDictionary<NSString *,VIMSession *> *sessions;
NSNotificationName const VIMSharingStateInvalidated = @"VIMSharingStateInvalidated";
static NSMutableDictionary<NSString *,NSUUID *> *pendingRosettaStarts;
static NSMutableDictionary<NSString *,VIMPerformanceMonitorController *> *performanceMonitors;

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
static BOOL VIMSkipsDevelopmentPowerConfirmation(void) {
    return [NSUserDefaults.standardUserDefaults boolForKey:@"VIMSkipPowerConfirmation"]||
        [NSProcessInfo.processInfo.arguments containsObject:@"--development-no-power-confirmation"];
}
typedef NS_ENUM(NSUInteger,VIMBootOperation) {VIMBootStart,VIMBootStartToFirmware,VIMBootPrepare,VIMBootInstall,VIMBootRepair};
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
@property VIMPlayButton *playButton;
@property NSImageView *mark;
@property NSTextField *nameField;
- (instancetype)initWithGuest:(NSString *)guest name:(NSString *)name target:(id)target action:(SEL)action;
@end
@implementation VIMStoppedMacView
- (instancetype)initWithGuest:(NSString *)guest name:(NSString *)name target:(id)target action:(SEL)action {
    if((self=[super initWithFrame:NSZeroRect])) {
        self.guest=guest;self.wantsLayer=YES;self.layer.masksToBounds=YES;
        NSImage *image=[NSImage imageNamed:[guest stringByAppendingString:@"Wallpaper"]]?:[NSImage imageNamed:@"tigerWallpaper"];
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
        self.playButton.toolTip=VIMLocalized(@"session.start-this-mac", @"Start this Mac");self.playButton.accessibilityLabel=[NSString stringWithFormat:VIMLocalized(@"ui.start", @"Start %@"),name];self.playButton.keyEquivalent=@"\r";
        [self addSubview:self.playButton];
        NSImage *product=VIMGuestProductImage(guest);
        if(!product&&![@[@"tiger",@"leopard",@"snowleopard"] containsObject:guest])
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
    self.wallpaper.image=[NSImage imageNamed:[self.guest stringByAppendingString:@"Wallpaper"]];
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
@interface VIMSession () <NSWindowDelegate,NSMenuItemValidation,NSMenuDelegate,NSToolbarDelegate,NSToolbarItemValidation,VIMPerformanceMonitorDataSource>
@property VIMMachine *machine;
@property VIMPerformanceMonitorController *performanceMonitor;
@property(copy) NSString *launchedPriorityExecutables;
@property NSTask *task;
@property NSFileHandle *log;
@property VIMMetalView *displayView;
@property VIMDisplayConnection *displayConnection;
@property VIMQMPConnection *control;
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
@property(weak) NSToolbarItem *performanceMonitorToolbarItem;
@property(weak) NSToolbarItem *pauseToolbarItem;
@property(copy) NSString *liveControlPath;
@property uint64_t liveControlSeq;
@property NSInteger liveActiveMaxTier;
@property(copy) NSString *liveTierScope;
@property BOOL liveTier3Enabled;
@property(copy) NSDictionary<NSString *, id> *lastLiveHVDBTStatus;
@property NSTimer *liveTier3PollTimer;
@property VIMHotProcessDetector *hotProcessDetector;
@property VIMTier3SuggestionPopover *tier3SuggestionPopover;
@property dispatch_queue_t processHashQueue;
@property NSLock *processHashLock;
@property NSMutableDictionary<NSString *, NSDictionary *> *processPageHashCache;
@property NSMutableSet<NSString *> *processPageHashInFlight;
@property NSMutableDictionary<NSString *, NSNumber *> *liveProcessTierOverrides;
@property NSMutableSet<NSString *> *sessionTier3BoostedExes;
@property NSMutableSet<NSString *> *sessionTier3BoostingExes;
@property NSMutableSet<NSString *> *sessionIgnoredTier3Exes;
@property NSMutableDictionary<NSString *, NSNumber *> *prevHotPageHitsByExe;
@property BOOL hasPrevLiveCPU;
@property double prevLiveCPUTime;
@property uint64_t prevLiveCPUUserTicks;
@property uint64_t prevLiveCPUSysTicks;
@property double lastQemuHostCPUPercent;
@property(copy) NSString *lastLivePrioSidecarPath;
@property(copy) NSArray<NSDictionary<NSString *, id> *> *lastEnrichedGuestProcesses;
- (void)refreshSharingToolbarMenu;
- (void)configureLiveHVDBTControlInEnvironment:(NSMutableDictionary *)environment;
- (void)startLiveTier3Telemetry;
- (BOOL)setLiveExecutionTier:(NSInteger)tier scope:(NSString *)scope;
- (void)promoteRunningProcessToTier3:(NSString *)exeName persistAlways:(BOOL)persistAlways completion:(nullable void (^)(BOOL ok,NSDictionary *_Nullable details))completion;
- (void)setLiveTier:(NSInteger)tier forProcess:(NSString *)exeName completion:(nullable void (^)(BOOL ok,NSDictionary *_Nullable details))completion;
- (void)presentTier3SuggestionForProcess:(NSString *)exeName cpuPercent:(double)cpuPercent;
@end

@interface VIMVMwareToolsDownloader : NSObject <NSURLSessionDownloadDelegate>
@property (copy) NSString *downloadKey;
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

@implementation VIMLiveHVDBTControl

+ (BOOL)writeControlFileAtPath:(NSString *)path
                           seq:(uint64_t)seq
                       maxTier:(NSInteger)maxTier
                         scope:(NSString *)scope
                      t3Enable:(BOOL)t3Enable
                prioReloadPath:(nullable NSString *)prioReloadPath
                         error:(NSError *_Nullable *_Nullable)error {
    return [self writeControlFileAtPath:path
                                    seq:seq
                                maxTier:maxTier
                                  scope:scope
                               t3Enable:t3Enable
                                forceT3:NO
                         prioReloadPath:prioReloadPath
                                  error:error];
}

+ (BOOL)writeControlFileAtPath:(NSString *)path
                           seq:(uint64_t)seq
                       maxTier:(NSInteger)maxTier
                         scope:(NSString *)scope
                      t3Enable:(BOOL)t3Enable
                       forceT3:(BOOL)forceT3
                prioReloadPath:(nullable NSString *)prioReloadPath
                         error:(NSError *_Nullable *_Nullable)error {
    if (!path.length) {
        if (error) {
            *error = [NSError errorWithDomain:@"com.aotianneo.chimeravm.live-ctl"
                                         code:1
                                     userInfo:@{NSLocalizedDescriptionKey: @"Missing hvdbt-ctl path"}];
        }
        return NO;
    }
    NSInteger clampedTier = MAX((NSInteger)1, MIN((NSInteger)3, maxTier));
    NSString *normScope = [scope isEqualToString:@"all"] ? @"all" : @"priority";
    NSMutableString *body = [NSMutableString stringWithFormat:
        @"seq=%llu\nmax_tier=%ld\ntier_scope=%@\nt3_enable=%d\n",
        (unsigned long long)seq,
        (long)clampedTier,
        normScope,
        t3Enable ? 1 : 0];
    if (forceT3 && t3Enable) {
        [body appendString:@"force_t3=1\n"];
    }
    if (prioReloadPath.length) {
        [body appendFormat:@"prio_reload=%@\n", prioReloadPath];
    }
    NSData *data = [body dataUsingEncoding:NSUTF8StringEncoding];
    NSString *tmpPath = [path stringByAppendingFormat:@".tmp.%d.%llu", getpid(), (unsigned long long)seq];
    int fd = open(tmpPath.fileSystemRepresentation, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:errno userInfo:nil];
        return NO;
    }
    const uint8_t *ptr = (const uint8_t *)data.bytes;
    size_t rem = data.length;
    BOOL ok = YES;
    while (rem > 0) {
        ssize_t w = write(fd, ptr, rem);
        if (w < 0) {
            if (errno == EINTR) continue;
            ok = NO;
            break;
        }
        ptr += (size_t)w;
        rem -= (size_t)w;
    }
    if (ok && fsync(fd) != 0) ok = NO;
    if (close(fd) != 0) ok = NO;
    if (!ok || rename(tmpPath.fileSystemRepresentation, path.fileSystemRepresentation) != 0) {
        int savedErrno = errno;
        unlink(tmpPath.fileSystemRepresentation);
        if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:savedErrno userInfo:nil];
        return NO;
    }
    return YES;
}

+ (nullable NSDictionary<NSString *, id> *)readStatusFileForControlPath:(NSString *)controlPath {
    if (!controlPath.length) return nil;
    NSString *statusPath = [controlPath stringByAppendingString:@".status"];
    NSData *data = [NSData dataWithContentsOfFile:statusPath];
    if (!data.length) return nil;
    id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
    return [obj isKindOfClass:NSDictionary.class] ? (NSDictionary<NSString *, id> *)obj : nil;
}

+ (uint8_t)hvprioTierForPriorityLevel:(nullable NSString *)level {
    if ([level isKindOfClass:NSString.class]) {
        if ([level isEqualToString:@"tier3"]) return VIM_HVPRIO_TIER_LIVE3;
        if ([level isEqualToString:@"high"]) return VIM_HVPRIO_TIER_HIGH;
    }
    return VIM_HVPRIO_TIER_MAX;
}

+ (uint8_t)hvprioTierForLiveOverrideTier:(NSInteger)tier {
    if (tier == 1) return VIM_HVPRIO_TIER_CAP_T1;
    if (tier == 2) return VIM_HVPRIO_TIER_CAP_T2;
    return VIM_HVPRIO_TIER_LIVE3;
}

+ (BOOL)parsePageHashValue:(id)val outHash:(uint64_t *)outHash {
    if (!val || !outHash) return NO;
    if ([val isKindOfClass:NSNumber.class]) {
        *outHash = [(NSNumber *)val unsignedLongLongValue];
        return YES;
    }
    if ([val isKindOfClass:NSString.class]) {
        const char *s = [(NSString *)val UTF8String];
        if (!s || !s[0]) return NO;
        char *end = NULL;
        unsigned long long parsed = strtoull(s, &end, 16);
        if (end && end != s) {
            *outHash = (uint64_t)parsed;
            return YES;
        }
    }
    return NO;
}

+ (NSDictionary<NSString *, id> *)attributeProcessStatsForOwnHashes:(NSSet<NSNumber *> *)ownHashes
                                                          sysHashes:(NSSet<NSNumber *> *)sysHashes
                                                         ownModules:(NSArray<NSString *> *)ownModules
                                                       aotHistogram:(NSDictionary<NSNumber *, NSDictionary<NSString *, NSNumber *> *> *)histogram
                                                         liveStatus:(nullable NSDictionary<NSString *, id> *)liveStatus {
    uint64_t aotT1 = 0, aotT2 = 0, aotPin = 0, aotT3 = 0;
    for (NSNumber *h in ownHashes) {
        NSDictionary<NSString *, NSNumber *> *rec = histogram[h];
        if (!rec) continue;
        aotT1 += [rec[@"t1"] unsignedLongLongValue];
        aotT2 += [rec[@"t2"] unsignedLongLongValue];
        aotPin += [rec[@"pinned"] unsignedLongLongValue];
        aotT3 += [rec[@"t3"] unsignedLongLongValue];
    }
    uint64_t aotTotal = aotT1 + aotT2 + aotPin + aotT3;

    uint64_t sysAotTotal = 0;
    for (NSNumber *h in sysHashes) {
        if ([ownHashes containsObject:h]) continue; // Strict anti-double-count guard
        NSDictionary<NSString *, NSNumber *> *rec = histogram[h];
        if (!rec) continue;
        sysAotTotal += [rec[@"t1"] unsignedLongLongValue]
                     + [rec[@"t2"] unsignedLongLongValue]
                     + [rec[@"pinned"] unsignedLongLongValue]
                     + [rec[@"t3"] unsignedLongLongValue];
    }

    uint64_t liveHits = 0;
    uint64_t liveT1 = 0, liveT2 = 0, liveT3 = 0;
    NSMutableArray<NSString *> *opts = [NSMutableArray array];
    NSMutableSet<NSString *> *optSeen = [NSMutableSet set];

    void (^addOpt)(NSString *) = ^(NSString *tag) {
        if (![tag isKindOfClass:NSString.class] || !tag.length) return;
        if (![optSeen containsObject:tag]) {
            [optSeen addObject:tag];
            [opts addObject:tag];
        }
    };

    NSArray *hotPages = [liveStatus[@"hot_pages"] isKindOfClass:NSArray.class] ? liveStatus[@"hot_pages"] : nil;
    if (hotPages.count && ownHashes.count) {
        for (id item in hotPages) {
            if (![item isKindOfClass:NSDictionary.class]) continue;
            NSDictionary *hp = (NSDictionary *)item;
            uint64_t ph = 0;
            if (![self parsePageHashValue:hp[@"ph"] outHash:&ph]) continue;
            if (![ownHashes containsObject:@(ph)]) continue;
            liveHits += [hp[@"aot_hits"] unsignedLongLongValue];
            uint64_t ht1 = [hp[@"t1"] unsignedLongLongValue];
            uint64_t ht2 = [hp[@"t2"] unsignedLongLongValue];
            uint64_t ht3 = [hp[@"t3"] unsignedLongLongValue];
            NSInteger activeTier = [hp[@"active_tier"] integerValue];
            liveT1 += ht1;
            liveT2 += (ht2 > 0) ? ht2 : ((activeTier == 2) ? 1ULL : 0ULL);
            liveT3 += (ht3 > 0) ? ht3 : ((activeTier == 3) ? 1ULL : 0ULL);
            if ([hp[@"opts"] isKindOfClass:NSArray.class]) {
                for (id o in (NSArray *)hp[@"opts"]) {
                    if ([o isKindOfClass:NSString.class]) addOpt((NSString *)o);
                }
            }
        }
    }

    // Add factual tier tags derived from measured AOT/live counters if not already emitted by hot_pages.
    if (aotT3 > 0 || liveT3 > 0) addOpt(@"Tier-3 LLVM");
    if (aotPin > 0) addOpt(@"AOT-Pin");
    if (aotT2 > 0 || liveT2 > 0) addOpt(@"T2-Loop");
    if (aotT1 > 0 && opts.count == 0) addOpt(@"Tier-1 AOT");

    return @{
        @"aot_total": @(aotTotal),
        @"aot_t1": @(aotT1),
        @"aot_t2": @(aotT2),
        @"aot_pinned": @(aotPin),
        @"aot_t3": @(aotT3),
        @"sys_aot_total": @(sysAotTotal),
        @"live_aot_hits": @(liveHits),
        @"live_t1_loops": @(liveT1),
        @"live_t2_loops": @(liveT2),
        @"live_t3_loops": @(liveT3),
        @"optimizations": [opts copy],
        @"modules": ownModules ? [ownModules copy] : @[],
    };
}

@end

@interface VIMHotProcessDetector ()
@property(nonatomic, strong) NSMutableDictionary<NSString *, NSNumber *> *consecutiveCounts;
@property(nonatomic, strong) NSMutableSet<NSString *> *promptedThisSession;
@property(nonatomic) BOOL hasPromptedOnce;
@property(nonatomic) NSTimeInterval lastPromptTimestamp;
@end

@implementation VIMHotProcessDetector

+ (NSSet<NSString *> *)systemNoiseDenylist {
    static NSSet<NSString *> *deny = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        deny = [NSSet setWithArray:@[
            @"system", @"idle", @"system idle process", @"registry", @"memory compression",
            @"smss.exe", @"csrss.exe", @"wininit.exe", @"winlogon.exe", @"services.exe",
            @"lsass.exe", @"svchost.exe", @"dwm.exe", @"explorer.exe", @"taskhostw.exe",
            @"taskhost.exe", @"runtimebroker.exe", @"searchindexer.exe", @"searchui.exe",
            @"searchapp.exe", @"tiworker.exe", @"trustedinstaller.exe", @"msmpeng.exe",
            @"mpcmdrun.exe", @"smartscreen.exe", @"spoolsv.exe", @"conhost.exe",
            @"wmprvs.exe", @"wmiprvse.exe", @"audiodg.exe", @"fontdrvhost.exe",
            @"sihost.exe", @"ctfmon.exe", @"vmtoolsd.exe", @"vm3dservice.exe",
            @"vgauthservice.exe", @"qemu-ga.exe", @"taskmgr.exe",
        ]];
    });
    return deny;
}

+ (BOOL)isSystemNoiseProcessName:(NSString *)exeName {
    if (![exeName isKindOfClass:NSString.class] || !exeName.length) return YES;
    NSString *low = [[exeName stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] lowercaseString];
    if (!low.length) return YES;
    return [[self systemNoiseDenylist] containsObject:low];
}

- (instancetype)init {
    if ((self = [super init])) {
        _cpuThresholdPercent = 35.0;
        _requiredConsecutiveSamples = 3;
        _globalCooldownSeconds = 60.0;
        _consecutiveCounts = [NSMutableDictionary dictionary];
        _promptedThisSession = [NSMutableSet set];
    }
    return self;
}

- (void)reset {
    [self.consecutiveCounts removeAllObjects];
    [self.promptedThisSession removeAllObjects];
    self.hasPromptedOnce = NO;
    self.lastPromptTimestamp = 0.0;
}

- (nullable NSDictionary<NSString *, id> *)evaluateProcesses:(NSArray<NSDictionary<NSString *, id> *> *)processes
                                                 atTimestamp:(NSTimeInterval)now
                                                boostedExes:(NSSet<NSString *> *)boostedLower
                                                ignoredExes:(NSSet<NSString *> *)ignoredLower
                                             promptsEnabled:(BOOL)promptsEnabled
                                              llvmAvailable:(BOOL)llvmAvailable
                                              bubbleVisible:(BOOL)bubbleVisible {
    if (!promptsEnabled || !llvmAvailable) {
        [self.consecutiveCounts removeAllObjects];
        return nil;
    }

    // Aggregate CPU per lowercase exe name for eligible non-system, unboosted, non-ignored processes.
    NSMutableDictionary<NSString *, NSNumber *> *cpuByLower = [NSMutableDictionary dictionary];
    NSMutableDictionary<NSString *, NSString *> *displayByLower = [NSMutableDictionary dictionary];

    for (NSDictionary<NSString *, id> *p in processes) {
        NSString *name = [p[@"name"] isKindOfClass:NSString.class] ? p[@"name"] : @"";
        if (!name.length || [self.class isSystemNoiseProcessName:name]) continue;
        NSString *low = name.lowercaseString;
        if ([boostedLower containsObject:low] ||
            [ignoredLower containsObject:low] ||
            [self.promptedThisSession containsObject:low]) {
            continue;
        }
        id cpuObj = p[@"cpu_percent"] ?: p[@"cpuPercent"];
        double cpu = [cpuObj isKindOfClass:NSNumber.class] ? [(NSNumber *)cpuObj doubleValue] : 0.0;
        if (!isfinite(cpu) || cpu < 0.0) cpu = 0.0;
        cpuByLower[low] = @([cpuByLower[low] doubleValue] + cpu);
        if (!displayByLower[low]) displayByLower[low] = name;
    }

    // Remove streaks for processes that exited or cooled down below threshold.
    for (NSString *tracked in [self.consecutiveCounts.allKeys copy]) {
        NSNumber *c = cpuByLower[tracked];
        if (!c || c.doubleValue < self.cpuThresholdPercent) {
            [self.consecutiveCounts removeObjectForKey:tracked];
        }
    }

    // Increment streaks for hot eligible processes.
    for (NSString *low in cpuByLower) {
        if (cpuByLower[low].doubleValue >= self.cpuThresholdPercent) {
            NSUInteger next = [self.consecutiveCounts[low] unsignedIntegerValue] + 1;
            self.consecutiveCounts[low] = @(next);
        }
    }

    if (bubbleVisible) return nil;
    if (self.hasPromptedOnce && (now - self.lastPromptTimestamp) < self.globalCooldownSeconds) {
        return nil;
    }

    NSString *bestLow = nil;
    double bestCPU = 0.0;
    for (NSString *low in self.consecutiveCounts) {
        if ([self.consecutiveCounts[low] unsignedIntegerValue] < self.requiredConsecutiveSamples) continue;
        double c = cpuByLower[low].doubleValue;
        if (!bestLow || c > bestCPU) {
            bestLow = low;
            bestCPU = c;
        }
    }
    if (!bestLow) return nil;

    NSString *bestName = displayByLower[bestLow] ?: bestLow;
    self.hasPromptedOnce = YES;
    self.lastPromptTimestamp = now;
    [self.promptedThisSession addObject:bestLow];
    [self.consecutiveCounts removeObjectForKey:bestLow];
    return @{@"name": bestName, @"cpu_percent": @(bestCPU)};
}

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
        _minDispatchInterval = 0.008;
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
}
- (void)updateInstallationActivity {
    BOOL setup=self.machine.configuration[@"InstallerMedia"]!=nil||
        [self.machine.configuration[@"InstallState"] isEqual:@"patching"]||
        [self.machine.configuration[@"InstallState"] isEqual:@"host-populated"];
    BOOL halted=[@[@"paused",@"suspended",@"shutdown",@"io-error",@"guest-panicked",@"internal-error",@"watchdog"] containsObject:self.lastRunState?:@""];
    BOOL active=self.task.running&&!halted&&(self.preparing||self.preparationRequested||self.installationRequested||
        (setup&&!self.completionGuestReport)||self.machine.hasPendingHostAssemblyVerification||self.machine.hasPendingGuestUpdate);
    if(active&&!self.sleepActivity)self.sleepActivity=[VIMInstallationActivity beginWithReason:VIMLocalized(@"session.installing-macos-in-a-virtual-mac", @"Installing macOS in a virtual Mac")];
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
    // Hold NSActivityUserInitiatedAllowingIdleSystemSleep whenever visible or
    // compute_active == 1; release App Nap only when occluded/minimized AND compute == 0.
    BOOL active=self.task.running&&!halted&&(windowVisible||focused||self.sleepActivity!=nil||self.guestComputeActive);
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
        [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(refreshUSBToolbar:) name:@"VIMHostUSBChanged" object:nil];
        VIMStartHostUSBNotifications();
    }
    return self;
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
            if([[VIMAOTOptimizerController sharedController] isOptimizingMachine:cand.machine])continue;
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
    while(self.window.titlebarAccessoryViewControllers.count)[self.window removeTitlebarAccessoryViewControllerAtIndex:0];
    NSToolbar *toolbar=[[NSToolbar alloc] initWithIdentifier:running?@"GuestRunning":@"GuestStopped"];
    toolbar.delegate=self;toolbar.displayMode=NSToolbarDisplayModeIconOnly;toolbar.allowsUserCustomization=NO;
    self.window.toolbar=toolbar;VIMApplyToolbarAppearance(self.window);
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
    NSString *tip=paused?VIMLocalized(@"session.resume-this-mac", @"Resume this Mac"):VIMLocalized(@"session.pause-this-mac", @"Pause this Mac");
    NSImage *image=[NSImage imageWithSystemSymbolName:paused?@"play.fill":@"pause.fill" accessibilityDescription:title];
    BOOL enabled=self.task.running&&!self.preparing&&!self.shutdownRequested&&!self.forceResetRequested&&!self.pauseTransitionPending;
    item.label=title;
    item.paletteLabel=title;
    item.toolTip=tip;
    item.image=image;
    item.enabled=enabled;
    if([item.view isKindOfClass:NSButton.class]) {
        NSButton *button=(NSButton *)item.view;
        button.image=VIMToolbarSymbolImage(image);
        button.toolTip=tip;
        button.accessibilityLabel=title;
        button.enabled=enabled;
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
        return self.task.running&&!self.preparing&&!self.shutdownRequested&&!self.forceResetRequested&&!self.pauseTransitionPending;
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
        NSArray *children=self.machine.windowsGuest?
            @[@"GuestCPU",@"GuestPerformance",@"GuestMouse",@"GuestUSB",@"GuestOptical",@"GuestNetwork",@"GuestSharing",@"GuestControls"]:
            @[@"GuestApps",@"GuestCPU",@"GuestPerformance",@"GuestMouse",@"GuestUSB",@"GuestOptical",@"GuestNetwork",@"GuestSharing",@"GuestControls"];
        for(NSString *child in children) {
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
        item.target=self;item.action=@selector(showPerformanceMonitor:);
        self.performanceMonitorToolbarItem=item;
        return item;
    }
    NSDictionary *devices=@{@"GuestApps":@[VIMLocalized(@"menu.download-apps", @"Download Apps…"),@"appstore",@"downloadApps:"],@"GuestCPU":@[VIMLocalizedLabel(@"CPU & Memory"),@"cpu",@"showCPUSettings:"],@"GuestSharing":@[VIMLocalized(@"session.shared-folders", @"Shared Folders"),@"folder",@"showSharingSettings:"]};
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
    self.displayMode=VIMDisplayMode(self.machine.editableConfiguration);self.retinaEnabled=![self.displayMode isEqual:@"scaled"];
    VIMStoppedMacView *content=[[VIMStoppedMacView alloc] initWithGuest:self.machine.guest name:self.machine.name target:self action:@selector(startAgain:)];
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
    return VIMIsUEFIWindowsGuest(machine.guest)||
        [config[@"FirmwareSource"] isEqual:@"ovmf"]||
        [config[@"FirmwareSource"] isEqual:@"uefi"];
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
    return [self openMachine:machine bootToFirmware:NO extraEnvironment:nil error:error];
}
+ (BOOL)openMachine:(VIMMachine *)machine bootToFirmware:(BOOL)bootToFirmware error:(NSError **)error {
    return [self openMachine:machine bootToFirmware:bootToFirmware extraEnvironment:nil error:error];
}
+ (BOOL)openMachine:(VIMMachine *)machine
     bootToFirmware:(BOOL)bootToFirmware
   extraEnvironment:(nullable NSDictionary<NSString *, NSString *> *)extraEnvironment
              error:(NSError **)error {
    if(extraEnvironment.count&&!VIMGuestRequiresPVGHostSupport(machine.guest)) {
        if([VIMDiskMaintenance isMaintainingPackage:machine.URL]) {
            if(error)*error=VIMSessionError(VIMLocalized(@"diskmaintenance.wait-for-this-mac-s-disk-maintenance-to-finish-before-starting-it", @"Wait for this Mac’s disk maintenance to finish before starting it."));
            return NO;
        }
        return [self openMachineAfterHostCheck:machine bootToFirmware:bootToFirmware extraEnvironment:extraEnvironment error:error];
    }
    return [self requestMachine:machine operation:(bootToFirmware?VIMBootStartToFirmware:VIMBootStart) error:error];
}
+ (BOOL)prepareMachine:(VIMMachine *)machine error:(NSError **)error {
    return [self requestMachine:machine operation:VIMBootPrepare error:error];
}
+ (BOOL)installMachine:(VIMMachine *)machine error:(NSError **)error {
    return [self requestMachine:machine operation:VIMBootInstall error:error];
}
+ (BOOL)repairMachine:(VIMMachine *)machine error:(NSError **)error {
    return [self requestMachine:machine operation:VIMBootRepair error:error];
}
+ (BOOL)performBootOperation:(VIMBootOperation)operation machine:(VIMMachine *)machine error:(NSError **)error {
    if([VIMDiskMaintenance isMaintainingPackage:machine.URL]) {
        if(error)*error=VIMSessionError(VIMLocalized(@"diskmaintenance.wait-for-this-mac-s-disk-maintenance-to-finish-before-starting-it", @"Wait for this Mac’s disk maintenance to finish before starting it."));return NO;
    }
    switch(operation) {
        case VIMBootStart:return [self openMachineAfterHostCheck:machine bootToFirmware:NO error:error];
        case VIMBootStartToFirmware:return [self openMachineAfterHostCheck:machine bootToFirmware:YES error:error];
        case VIMBootPrepare:return [self prepareMachineAfterHostCheck:machine error:error];
        case VIMBootInstall:return [self installMachineAfterHostCheck:machine error:error];
        case VIMBootRepair:return [self repairMachineAfterHostCheck:machine error:error];
    }
    return NO;
}
+ (BOOL)requestMachine:(VIMMachine *)machine operation:(VIMBootOperation)operation error:(NSError **)error {
    NSAssert(NSThread.isMainThread,@"Session UI is main-thread owned");
    // These guests use the native host PassthroughOpenGL executor, not the
    // Intel PVG helper. Their TCG CPU does not require Rosetta to be installed.
    if(!VIMGuestRequiresPVGHostSupport(machine.guest))
        return [self performBootOperation:operation machine:machine error:error];
    NSString *notice=VIMHostUpdateNoticeForGuest(NSProcessInfo.processInfo.operatingSystemVersion,machine.guest);
    if(notice){VIMPresentHostUpdateRequiredAlert(notice,sessions[SessionKey(machine)].window?:NSApp.mainWindow);return YES;}
#if defined(__arm64__)
    NSString *key=SessionKey(machine);
    // Focusing an already running VM is not a new boot. Every actual start,
    // including installer VGA and automatic restarts, must pass a fresh probe.
    VIMSession *existing=sessions[key];
    if(existing.task.running||existing.networkStarting)
        return [self performBootOperation:operation machine:machine error:error];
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
        if(![self performBootOperation:operation machine:machine error:&failure])VIMPresentError(failure,window);
    });
    return YES; // asynchronous start request accepted, not a running-VM claim
#else
    return [self performBootOperation:operation machine:machine error:error];
#endif
}
+ (BOOL)openMachineAfterHostCheck:(VIMMachine *)machine error:(NSError **)error {
    return [self openMachineAfterHostCheck:machine bootToFirmware:NO extraEnvironment:nil error:error];
}
+ (BOOL)openMachineAfterHostCheck:(VIMMachine *)machine bootToFirmware:(BOOL)bootToFirmware error:(NSError **)error {
    return [self openMachineAfterHostCheck:machine bootToFirmware:bootToFirmware extraEnvironment:nil error:error];
}
+ (BOOL)openMachineAfterHostCheck:(VIMMachine *)machine
                   bootToFirmware:(BOOL)bootToFirmware
                 extraEnvironment:(nullable NSDictionary<NSString *, NSString *> *)extraEnvironment
                            error:(NSError **)error {
    NSAssert(NSThread.isMainThread,@"Session UI is main-thread owned");
    [[VIMAOTOptimizerController sharedController] noteMachineWillStart:machine];
    if(!sessions)sessions=[NSMutableDictionary dictionary];
    NSString *key=SessionKey(machine);
    VIMSession *existing=sessions[key];
    if(existing.task.running||existing.networkStarting) { [existing showWindow:nil];[existing.window makeKeyAndOrderFront:nil];return YES; }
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
    if(![VIMNetworkMode(machine.configuration) isEqual:@"shared"]) {
        session.networkClient=[VIMNetworkClient new];session.networkStarting=YES;
        if(existing){existing.window=nil;existing.performanceMonitor=nil;}
        sessions[key]=session;[session showStoppedScreen];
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
        @"app_socket":VIMDebugServer.sharedServer.socketPath?:@"",
    } mutableCopy];
    if(self.debugQGAPath.length)snap[@"qga_socket"]=self.debugQGAPath;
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
    if([tabName isEqualToString:@"heatmap"]) {
        [session.performanceMonitor selectBottomTab:0];
        [session.performanceMonitor selectLiveProcessesViewMode:0];
    } else if([tabName isEqualToString:@"processes"]) {
        [session.performanceMonitor selectBottomTab:0];
        [session.performanceMonitor selectLiveProcessesViewMode:1];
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
        NSDictionary *snap=[session performanceMonitorSnapshot];
        completion(@{
            @"ok":@YES,
            @"path":dest,
            @"bytes":@(png.length),
            @"tier3_blocks":snap[@"tier3_blocks"]?:@0,
            @"auto_tier3_idle_ac":snap[@"auto_tier3_idle_ac"]?:@YES,
            @"snapshot":snap,
        });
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
+ (void)debugSetLiveTierForMachineQuery:(NSString *)query
                                   tier:(NSInteger)tier
                                  scope:(nullable NSString *)scope
                             completion:(void (^)(NSDictionary *result))completion {
    VIMSession *session=[self debugFindRunningSessionForQuery:query];
    if(!session) {
        completion(@{@"ok":@NO,@"error":@"vm_not_running"});return;
    }
    if(!session.liveControlPath.length) {
        completion(@{@"ok":@NO,@"error":@"hvdbt_live_control_unavailable"});return;
    }
    NSString *effectiveScope=[scope isEqualToString:@"all"]?@"all":@"priority";
    if(![session setLiveExecutionTier:tier scope:effectiveScope]) {
        completion(@{@"ok":@NO,@"error":@"write_live_control_failed"});return;
    }
    uint64_t expectedSeq=session.liveControlSeq;
    NSString *ctlPath=[session.liveControlPath copy];
    NSDate *deadline=[NSDate dateWithTimeIntervalSinceNow:0.5];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
        NSDictionary *status=nil;
        BOOL acked=NO;
        while(YES) {
            status=[VIMLiveHVDBTControl readStatusFileForControlPath:ctlPath];
            if(status&&[status[@"seq"] unsignedLongLongValue]>=expectedSeq) {
                acked=YES;break;
            }
            if(deadline.timeIntervalSinceNow<=0)break;
            usleep(20000);
        }
        dispatch_async(dispatch_get_main_queue(),^{
            if(status)session.lastLiveHVDBTStatus=status;
            [session.performanceMonitor noteSessionStateChanged];
            completion(@{
                @"ok":@YES,
                @"seq":@(expectedSeq),
                @"acked":@(acked),
                @"tier":@(session.liveActiveMaxTier),
                @"scope":session.liveTierScope?:@"priority",
                @"status":status?:@{},
            });
        });
    });
}
+ (void)debugPromoteProcessTier3ForMachineQuery:(NSString *)query
                                        process:(NSString *)processName
                                         always:(BOOL)always
                                     completion:(void (^)(NSDictionary *result))completion {
    VIMSession *session=[self debugFindRunningSessionForQuery:query];
    if(!session) {
        completion(@{@"ok":@NO,@"error":@"vm_not_running"});return;
    }
    if(!processName.length) {
        completion(@{@"ok":@NO,@"error":@"missing_process_field"});return;
    }
    [session promoteRunningProcessToTier3:processName persistAlways:always completion:^(BOOL ok,NSDictionary *details) {
        NSMutableDictionary *res=[@{@"ok":@(ok),@"process":processName,@"always":@(always)} mutableCopy];
        if(details)[res addEntriesFromDictionary:details];
        completion(res);
    }];
}
+ (void)debugSetProcessTierForMachineQuery:(NSString *)query
                                   process:(NSString *)processName
                                      tier:(NSInteger)tier
                                completion:(void (^)(NSDictionary *result))completion {
    VIMSession *session=[self debugFindRunningSessionForQuery:query];
    if(!session) {
        completion(@{@"ok":@NO,@"error":@"vm_not_running"});return;
    }
    if(!processName.length||tier<1||tier>3) {
        completion(@{@"ok":@NO,@"error":@"invalid_process_or_tier"});return;
    }
    [session setLiveTier:tier forProcess:processName completion:^(BOOL ok,NSDictionary *details) {
        NSMutableDictionary *res=[@{@"ok":@(ok),@"process":processName,@"tier":@(tier)} mutableCopy];
        if(details)[res addEntriesFromDictionary:details];
        completion(res);
    }];
}
+ (void)debugTriggerTier3PromptForMachineQuery:(NSString *)query
                                       process:(NSString *)processName
                                    cpuPercent:(double)cpuPercent
                                    completion:(void (^)(NSDictionary *result))completion {
    VIMSession *session=[self debugFindRunningSessionForQuery:query];
    if(!session) {
        for(VIMSession *s in sessions.allValues) {
            if([s.machine.name isEqualToString:query]||[s.machine.configuration[@"Identifier"] isEqualToString:query]) {
                session=s;break;
            }
        }
    }
    if(!session||!session.window) {
        completion(@{@"ok":@NO,@"error":@"vm_session_not_open"});return;
    }
    NSString *exe=processName.length?processName:@"7zFM.exe";
    double pct=(isfinite(cpuPercent)&&cpuPercent>0.0)?cpuPercent:142.0;
    [session presentTier3SuggestionForProcess:exe cpuPercent:pct];
    NSRect anchor=[session performanceMonitorToolbarAnchorRectInScreen];
    NSRect popFrame=session.tier3SuggestionPopover.panel.frame;
    NSPoint tip=session.tier3SuggestionPopover.arrowTipScreenPoint;
    completion(@{
        @"ok":@YES,
        @"process":exe,
        @"cpu_percent":@(pct),
        @"shown":@(session.tier3SuggestionPopover.isShown),
        @"parent_window_key":@(session.window.isKeyWindow),
        @"popover_is_key":@(session.tier3SuggestionPopover.panel.isKeyWindow),
        @"anchor_rect":@{@"x":@(anchor.origin.x),@"y":@(anchor.origin.y),@"w":@(anchor.size.width),@"h":@(anchor.size.height)},
        @"popover_frame":@{@"x":@(popFrame.origin.x),@"y":@(popFrame.origin.y),@"w":@(popFrame.size.width),@"h":@(popFrame.size.height)},
        @"arrow_tip":@{@"x":@(tip.x),@"y":@(tip.y)},
    });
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
    if(session.task.running) {
        if([session.lastRunState isEqual:@"suspended"])return VIMLocalized(@"session.sleeping", @"Sleeping");
        if([session.lastRunState isEqual:@"paused"])return VIMLocalized(@"session.paused", @"Paused");
        BOOL installing=!machine.windowsGuest&&(machine.preMetalGuest?![machine.configuration[@"InstallState"]?:@"installed" isEqual:@"installed"]:machine.requiresInstallerDisplay);
        return installing?VIMLocalized(@"session.installing-macos", @"Installing macOS"):VIMLocalized(@"session.running", @"Running");
    }
    BOOL installing=!machine.windowsGuest&&(machine.preMetalGuest?![machine.configuration[@"InstallState"]?:@"installed" isEqual:@"installed"]:machine.requiresInstallerDisplay);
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
    if(!windowsGuest&&installer.length) {
        NSURL *URL=[self.machine.configuration[@"InstallerMediaShared"] boolValue]?
            [NSURL fileURLWithPath:installer]:[self.machine.URL URLByAppendingPathComponent:installer];
        if(![VIMInstallerAssembly validatePreparedMedia:URL guest:self.machine.guest error:error])return NO;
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
    [self ensureWindow];self.window.title=self.machine.name;self.window.contentView=[NSView new];
    NSView *content=self.window.contentView;
    self.displayView=[[VIMMetalView alloc] initWithFrame:NSZeroRect];self.displayView.translatesAutoresizingMaskIntoConstraints=NO;
    NSString *keyboardLayout=VIMHostKeyboardLayout();
    self.displayView.appleISOKeyboard=[keyboardLayout isEqual:@"iso"];
    self.displayView.guestHasNaturalScrolling=!self.machine.windowsGuest&&![@[@"tiger",@"leopard",@"snowleopard"] containsObject:self.machine.guest];
    self.displayView.supportsRelativeMouseMode=[self supportsRelativeMouse];
    self.pointerDeviceSynced=NO;
    // Apply this to the new view, not the view from the previous launch.
    // VGA draws its cursor into the frame and cannot receive PVG power messages.
    self.displayView.softwareCursor=installerDisplay&&!openGLDirectDisplay;
    self.displayView.nearestNeighborScaling=[self.displayScalingFilter isEqual:@"nearest"];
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
    if(!self.task.running&&self.machine)[[VIMAOTOptimizerController sharedController] noteMachineDidStop:self.machine];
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
            if(session.inputCoalescer) {
                NSTimeInterval frameInterval=1.0/(double)hostHz;
                session.inputCoalescer.minDispatchInterval=MAX(0.004,MIN(0.0167,frameInterval));
            }
        }
        [session updateVMActivity];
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
    self.displayMode=(installerDisplay&&!openGLDirectDisplay)?@"scaled":VIMDisplayMode(self.machine.configuration);self.retinaEnabled=![self.displayMode isEqual:@"scaled"];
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
    self.control=[[VIMQMPConnection alloc] initWithSocketPath:qmp];
    __weak VIMSession *eventSession=self;
    self.control.lifecycleEventHandler=^(NSDictionary *event){
        VIMSession *session=eventSession;if(!session)return;
        NSString *kind=event[@"event"];
        if([kind isEqual:@"DEVICE_DELETED"])[session.usbClient deviceWasDeleted:event[@"data"][@"device"] control:session.control];
        if([kind isEqual:@"DEVICE_DELETED"])for(NSUInteger slot=1;slot<VIMImageSlotCount;slot++)
            if([event[@"data"][@"device"] isEqual:[NSString stringWithFormat:@"image-usb-%lu",(unsigned long)slot]])[session.imageDevices removeObject:@(slot)];
        if([kind isEqual:@"RESET"]) {
            session.guestIPAddresses=nil;
            session.displayToolDirectory=nil;
            session.displayView.displaySleeping=YES;session.displayView.displaySleeping=NO;
        } else if([kind isEqual:@"SUSPEND"]||[kind isEqual:@"SHUTDOWN"]) {
            if([kind isEqual:@"SHUTDOWN"]&&[@[@"guest-reset",@"host-qmp-system-reset"] containsObject:event[@"data"][@"reason"]?:@""]&&
               !session.shutdownRequested&&!session.closeAfterShutdown&&
               ![NSProcessInfo.processInfo.arguments containsObject:@"--trace-boot-exceptions"])session.relaunchForGuestReboot=YES;
            session.displayView.displaySleeping=YES;session.statePanel.hidden=YES;
            if([kind isEqual:@"SUSPEND"]){session.lastRunState=@"suspended";session.status.stringValue=VIMLocalized(@"session.sleeping", @"Sleeping");[session updatePauseToolbarItem];[session.performanceMonitor noteSessionStateChanged];[NSNotificationCenter.defaultCenter postNotificationName:@"VIMLibraryChanged" object:nil];}
        } else if([kind isEqual:@"WAKEUP"]||[kind isEqual:@"RESUME"]) {
            [session applyRunState:@"running"];
        } else if([kind isEqual:@"STOP"]) {
            [session applyRunState:@"paused"];
        } else if([kind isEqual:@"DEVICE_TRAY_MOVED"]&&[event[@"data"][@"tray-open"] isEqual:@YES]&&!session.mediaChangePending) {
            NSString *identifier=event[@"data"][@"id"]?:event[@"data"][@"device"];
            NSMutableDictionary *removed=[NSMutableDictionary new];
            if([identifier isEqual:VIMImageSlotDevice(0,session.insertedMediaFormat)]) {
                if(session.insertedMediaPath.length)removed[@0]=session.insertedMediaPath;
                session.insertedMediaPath=@"";session.insertedMediaFormat=nil;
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
    self.displayMode=(installerDisplay&&!openGLDirectDisplay)||classicInstaller?@"scaled":VIMDisplayMode(config);
    if(openGLDirectDisplay&&self.supportsRetinaDisplay&&!config[@"DisplayMode"]&&!config[@"RetinaEnabled"]&&self.window.backingScaleFactor<=1)
        self.displayMode=@"scaled";
    self.retinaEnabled=![self.displayMode isEqual:@"scaled"];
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
        if([key isEqual:@"InstallerMedia"]&&[config[@"InstallerMediaShared"] boolValue])return VIMOptionPath(config[key]);
        return VIMOptionPath([self.machine.URL.path stringByAppendingPathComponent:config[key]]);
    };
    NSString *memory=[config[@"MemoryMiB"] stringValue];
    // The documented shared network is IPv4. Do not advertise a second IPv6
    // default route that can black-hole connections on IPv4-only host networks.
    NSMutableString *network=[NSMutableString stringWithString:@"user,id=net0,ipv6=off"];
    NSString *mac=VIMNetworkMACAddress(config);
    if([config[@"SSHEnabled"] boolValue])[network appendFormat:@",hostfwd=tcp:127.0.0.1:%ld-:22",[config[@"SSHPort"] integerValue]];
    if([config[@"FileSharingEnabled"] boolValue])[network appendFormat:@",hostfwd=tcp:127.0.0.1:%ld-:445",[config[@"FileSharingPort"] integerValue]];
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
    BOOL emulation=developmentTCG||VIMCPUUsesEmulation(cpuConfiguration,appleSilicon);
    NSUInteger configuredCPU=MAX((NSUInteger)1,[config[@"CPUCount"] unsignedIntegerValue]);
    NSUInteger configuredMemory=MAX((NSUInteger)1024,[config[@"MemoryMiB"] unsignedIntegerValue]);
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
    NSString *prioPagesLog=nil;
    if(windowsGuest) {
        BOOL isWinXP=VIMIsXPWindowsGuest(self.machine.guest);
        BOOL isWin2022=[self.machine.guest isEqual:@"win2022"];
        BOOL isWin7=[self.machine.guest isEqual:@"win7"];
        BOOL isVista=[self.machine.guest isEqual:@"vista"];
        BOOL uefiWindows=VIMIsUEFIWindowsGuest(self.machine.guest)||[config[@"FirmwareSource"] isEqual:@"ovmf"]||[config[@"FirmwareSource"] isEqual:@"uefi"];
        NSString *diskFormat=[config[@"DiskFormat"] isEqual:@"raw"]?@"raw":@"qcow2";
        if(!config[@"DiskFormat"]&&[[config[@"Disk"] pathExtension].lowercaseString isEqual:@"raw"])diskFormat=@"raw";
        NSString *diskBus=config[@"DiskBus"];
        BOOL useIDE=[diskBus isEqual:@"ide"]||(isWinXP&&!diskBus.length);
        BOOL useVirtioBlk=!useIDE&&([diskBus isEqual:@"virtio"]||[diskBus isEqual:@"virtio-blk"]);
        BOOL useAHCI=!useIDE&&!useVirtioBlk;
        NSString *gpuPref=NSProcessInfo.processInfo.environment[@"VIM_WINDOWS_GPU"]?:config[@"WindowsGPU"];
        BOOL stdVGA=[gpuPref isEqual:@"vga"];
        NSString *winMemory=isWinXP?[NSString stringWithFormat:@"%lu",(unsigned long)MAX((NSUInteger)512,MIN((NSUInteger)memory.integerValue,VIMXPMaximumMemoryMiB))]:memory;
        uint32_t initialRefreshMHz=VIMConfiguredRefreshRateMHz(self.machine.editableConfiguration,self.window.screen?:NSScreen.mainScreen);
        self.lastRequestedRefreshMHz=initialRefreshMHz;
        self.displayView.asynchronousDrawableAcquisition=YES;
        self.displayView.autoRefreshRate=[self.displayRefreshRate isEqual:@"auto"];
        self.displayView.targetRefreshRateHz=(initialRefreshMHz+500)/1000;
        self.lastRequestedSize=initialPixels;
        if(self.dynamicResolutionEnabled)
            [self.displayConnection requestWidth:initialPixels.width height:initialPixels.height density:0];

        baseArguments=[NSMutableArray arrayWithArray:@[
            @"-name",VIMOptionPath(self.machine.name),
            @"-L",bios,
            @"-machine",(uefiWindows?@"q35,hpet=off,vmport=on":(isWinXP?@"pc,hpet=off,vmport=on,max-ram-below-4g=3G":@"pc,hpet=on,vmport=on")),
            @"-accel",(appleSilicon||emulation)?@"tcg,tb-size=2048,thread=multi":@"hvf",
            @"-cpu",cpu,
            @"-smp",[NSString stringWithFormat:@"%lu,sockets=1,cores=%lu,threads=1",(unsigned long)effectiveCPU,(unsigned long)effectiveCPU],
            @"-m",winMemory,
            @"-rtc",@"base=localtime",
            @"-nodefaults",
            @"-vga",stdVGA?@"std":@"none",
            @"-display",@"none"]];
        [baseArguments addObjectsFromArray:[VIMSession windowsUSBArgumentsForGuest:self.machine.guest]];
        if(!stdVGA) {
            [baseArguments addObjectsFromArray:@[
                @"-device",isWinXP?@"vmware-svga,vgpu=9,vgamem_mb=64":@"vmware-svga,vgpu=11,vgamem_mb=256"]];
        }
        BOOL passPowerStatus=VIMGuestSupportsBatteryPassthrough(self.machine.guest)&&[config[@"PassPowerStatus"] boolValue];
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
                root.length?[root stringByAppendingPathComponent:@"prebuilt/firmware/OVMF_CODE.fd"]:@"",
                @"/Users/admin/.gemini/antigravity/scratch/win11-pe-test/OVMF_CODE.fd"];
            NSString *foundOVMF=nil;
            for(NSString *cand in ovmfCandidates) {
                if(cand.length&&[NSFileManager.defaultManager fileExistsAtPath:cand]){foundOVMF=cand;break;}
            }
            if(!foundOVMF) {
                if(error)*error=VIMSessionError(VIMLocalized(@"session.missing-ovmf-firmware", @"This app is missing OVMF_CODE.fd firmware. Rebuild or reinstall the complete app."));
                [self cleanUp];return NO;
            }
            [baseArguments addObjectsFromArray:@[
                @"-drive",[NSString stringWithFormat:@"if=pflash,format=raw,readonly=on,file=%@",VIMOptionPath(foundOVMF)]]];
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
        if(useIDE) {
            NSString *driveOpt=[diskFormat isEqual:@"raw"]?
                [NSString stringWithFormat:@"id=system,if=none,format=raw,cache=writeback,file=%@",path(@"Disk")]:
                [NSString stringWithFormat:@"id=system,if=none,format=qcow2,l2-cache-size=16M,refcount-cache-size=4M,discard=unmap,detect-zeroes=unmap,file=%@",path(@"Disk")];
            [baseArguments addObjectsFromArray:@[
                @"-drive",driveOpt,
                @"-device",@"ide-hd,id=system-disk,bus=ide.0,unit=0,drive=system,bootindex=0"]];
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
            @"-serial",[NSString stringWithFormat:@"file:%@",VIMOptionPath([self.machine.URL.path stringByAppendingPathComponent:@"State/serial.log"])],
            @"-monitor",@"none",
            @"-action",@"reboot=shutdown"]];
        if(!config[@"AudioEnabled"]||[config[@"AudioEnabled"] boolValue]) {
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
        if(config[@"NetworkConnected"]&&![config[@"NetworkConnected"] boolValue])[baseArguments addObject:@"-S"];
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
        NSString *opticalDrive=optical.length?[NSString stringWithFormat:@"id=cdrom,if=none,media=cdrom,format=raw,readonly=on,file=%@",VIMOptionPath(optical)]:@"id=cdrom,if=none,media=cdrom,readonly=on";
        [baseArguments addObjectsFromArray:@[@"-drive",opticalDrive,@"-device",uefiWindows?@"ide-cd,id=cdrom-device,bus=ide.1,drive=cdrom,bootindex=2":@"ide-cd,id=cdrom-device,bus=ide.1,unit=0,drive=cdrom,bootindex=1"]];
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
        self.insertedMediaPath=optical?:@"";self.insertedMediaFormat=opticalFormat;
        self.additionalMedia=[NSMutableDictionary new];
        self.imageDevices=[NSMutableSet new];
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
    if(openGLInprocess || (config[@"NetworkConnected"]&&![config[@"NetworkConnected"] boolValue]))[baseArguments addObject:@"-S"];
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
    // The VM preference, not a leftover research-shell variable, owns the
    // backend. Keep optional experimental modes and diagnostic polling off.
    for(NSString *key in environment.allKeys)
        if([key hasPrefix:@"LC_HVDBT"]||[key hasPrefix:@"ENGINE_"]||
           [key isEqual:@"VIM_HYBRID_WATCHDOG"])[environment removeObjectForKey:key];
    BOOL referenceTCG=NO;
    if(windowsGuest) {
        [environment addEntriesFromDictionary:VIMWindowsHybridEnvironment()];
        environment[@"LC_HVDBT"]=appleSilicon&&!emulation?@"1":@"0";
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
                    tiers[exeCnt++]=[VIMLiveHVDBTControl hvprioTierForPriorityLevel:d[@"Level"]];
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
        NSString *aeroRT=NSProcessInfo.processInfo.environment[@"AERO_RUNTIME_DIR"];
        NSArray *rtCandidates=@[
            aeroRT?:@"",
            [NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:@"Runtime/aero-runtime"],
            [NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:@"Runtime"],
            @"/Users/admin/.gemini/antigravity/scratch/aero-runtime"];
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
        environment[@"VMVGA_VSYNC_THREAD"]=@"FALSE";
        environment[@"VMVGA_HOST_VSYNC_IRQ"]=@"1";
        environment[@"VMVGA_D3D9_EXTRA_CAPS"]=@"1";
        if(![self.displayRefreshRate isEqual:@"auto"])
            environment[@"VMVGA_VSYNC_HZ"]=self.displayRefreshRate;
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
        if(appleSilicon&&!emulation) {
            [self configureLiveHVDBTControlInEnvironment:environment];
        }
        if(self.debugLaunchEnvironment.count)[environment addEntriesFromDictionary:self.debugLaunchEnvironment];
        self.task.environment=environment;
    } else {
    [environment addEntriesFromDictionary:VIMHybridBaselineEnvironment()];
    environment[@"LC_HVDBT"]=appleSilicon&&!emulation?@"1":@"0";
    if(appleSilicon&&!emulation) {
        [self configureLiveHVDBTControlInEnvironment:environment];
    }
    [self.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] CPU backend: %@\n",
        emulation?@"Emulation (TCG)":appleSilicon?@"Hybrid Hypervisor (TCG fallback)":@"Native Hypervisor"] dataUsingEncoding:NSUTF8StringEncoding]];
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
    // Never inherit a developer's routing override into an unrelated VM.
    [environment removeObjectForKey:@"VIM_AUDIO_OUTPUT_DEVICE"];
    [environment removeObjectForKey:@"VIM_AUDIO_INPUT_DEVICE"];
    for(NSNumber *input in @[@NO,@YES]) {
        NSString *uid=input.boolValue?audioInput:VIMAudioSelection(config,NO);
        if([@[@"default",@"disabled"] containsObject:uid])continue;
        NSArray *devices=VIMHostAudioDevices(input.boolValue);NSDictionary *choice=nil;
        for(NSDictionary *device in devices)if([device[@"UID"] isEqual:uid])choice=device;
        NSUInteger matches=0;for(NSDictionary *device in devices)if([device[@"Name"] isEqual:choice[@"Name"]])matches++;
        if(!choice||matches!=1) {
            if(error)*error=VIMSessionError(VIMLocalized(@"session.the-selected-sound-device-is-unavailable-or-has-a-duplicate", @"The selected sound device is unavailable or has a duplicate name. Choose Default or another device in Sound settings."));
            [self cleanUp];return NO;
        }
        environment[input.boolValue?@"VIM_AUDIO_INPUT_DEVICE":@"VIM_AUDIO_OUTPUT_DEVICE"]=choice[@"Name"];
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
    [self.log writeData:[@"\n[ChimeraVM] Memory ordering: normal runtime barriers\n" dataUsingEncoding:NSUTF8StringEncoding]];
    if(referenceTCG)[self.log writeData:[@"\n[ChimeraVM] Development TCG control: optional CPU fast paths disabled; graphics unchanged.\n" dataUsingEncoding:NSUTF8StringEncoding]];
    [self.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] %@ runtime: %@\n",
        root.length?@"Development override":@"Bundled",qemu] dataUsingEncoding:NSUTF8StringEncoding]];
    if(win11UnattendLog.length)
        [self.log writeData:[[NSString stringWithFormat:@"[ChimeraVM] %@\n",win11UnattendLog] dataUsingEncoding:NSUTF8StringEncoding]];
    if(prioPagesLog.length)
        [self.log writeData:[[NSString stringWithFormat:@"[ChimeraVM] %@\n",prioPagesLog] dataUsingEncoding:NSUTF8StringEncoding]];
    if(self.bootToFirmwareOnStart)
        [self.log writeData:[(self.supportsSeaBIOSBootMenu?
            @"[ChimeraVM] Booting into SeaBIOS boot menu\n":
            @"[ChimeraVM] Booting into UEFI firmware setup\n") dataUsingEncoding:NSUTF8StringEncoding]];
    if(VIMGuestSupportsBatteryPassthrough(self.machine.guest)&&[config[@"PassPowerStatus"] boolValue])
        [self.log writeData:[@"[ChimeraVM] Battery passthrough: enabled (ACPI PNP0C0A + ACPI0003)\n" dataUsingEncoding:NSUTF8StringEncoding]];
    self.task.terminationHandler=^(NSTask *task){dispatch_async(dispatch_get_main_queue(), ^{
        VIMSession *session=weakSelf;if(!session||session.task!=task)return;
        session.displayView.inputHandler=nil;
        [session.control drainLifecycleEventsAfterExitWithCompletion:^{
        session.status.stringValue=[NSString stringWithFormat:VIMLocalized(@"ui.stopped-exit-d", @"Stopped (exit %d)"),task.terminationStatus];
        session.displayView.displaySleeping=YES;
        session.stateLabel.stringValue=task.terminationStatus==0?VIMLocalized(@"session.this-mac-is-shut-down", @"This Mac is shut down."):VIMLocalized(@"session.this-mac-stopped-unexpectedly-you-can-start-it-again-or", @"This Mac stopped unexpectedly. You can start it again or inspect Session Details.");
        session.statePanel.hidden=NO;session.stateAction.hidden=NO;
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
        session.forceResetRequested=NO;
        session.relaunchToFirmware=NO;
        session.relaunchForGraphics=NO;session.relaunchForGuestReboot=NO;
        NSURL *waitingURL=relaunch?session.pendingHostConnectionURL:nil;
        void (^waitingCompletion)(NSError *)=relaunch?session.pendingHostConnectionCompletion:nil;
        if(relaunch){session.pendingHostConnectionURL=nil;session.pendingHostConnectionCompletion=nil;}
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
            if(fresh&&[VIMSession openMachine:fresh bootToFirmware:firmwareReboot error:&failure]) {
                VIMSession *replacement=sessions[SessionKey(fresh)];
                replacement.pendingHostConnectionURL=waitingURL;replacement.pendingHostConnectionCompletion=waitingCompletion;
                if(guestReboot)replacement.recentGuestReboots=recent;
                [replacement.window setFrame:previousFrame display:YES];
                if(replacement.window!=previousWindow)[previousWindow close];
            } else {
                session.guestStatus.stringValue=failure.localizedDescription?:VIMLocalized(@"session.restart-paused-graphics-installation-needs-recovery", @"Restart paused: graphics installation needs recovery.");
                [NSNotificationCenter.defaultCenter postNotificationName:@"VIMLibraryChanged" object:nil];
                if(waitingCompletion)waitingCompletion(failure?:VIMSessionError(VIMLocalized(@"session.the-virtual-mac-couldn-t-restart-to-open-the-connection", @"The virtual Mac couldn’t restart to open the connection.")));
            }
        }
        }];
    });};
    if(![self.task launchAndReturnError:error]) { [self cleanUp];return NO; }
    [self publishDebugSessionSnapshot];
    if(appleSilicon&&!emulation) {
        [self startLiveTier3Telemetry];
    }
    [self.class syncPerformanceMonitorForSession:self];
    [self.performanceMonitor noteSessionStateChanged];
    if(windowsGuest) {
        [self.displayConnection bindSurfaceRendererPID:self.task.processIdentifier];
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
    if([config[@"FileSharingEnabled"] boolValue]&&[VIMNetworkMode(config) isEqual:@"shared"]) {
        self.smbService=[[VIMSMBService alloc] initWithMachine:self.machine port:[config[@"FileSharingPort"] unsignedShortValue]];
        NSError *sharingError=nil;
        if(![self.smbService start:&sharingError])[self.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] %@\n",sharingError.localizedDescription] dataUsingEncoding:NSUTF8StringEncoding]];
    }
    [self updateInstallationActivity];
    [self showWindow:nil];[self.window makeKeyAndOrderFront:nil];
    [self.displayView updateWindowVisibility];
    [self updateVMActivity];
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
    [self connectControlWithCompletion:^(NSError *failure){
        VIMSession *session=weakSelf;if(!session.task.running)return;
        session.status.stringValue=failure?failure.localizedDescription:VIMLocalized(@"session.running", @"Running");
        session.shutdownButton.enabled=failure==nil;
        if(!failure){[session.window.contentView layoutSubtreeIfNeeded];[session scheduleResize];}
        // Seed the known installed/installer range before delivering input;
        // the later bound-driver observation can still override it.
        session.legacyTabletGuest=VIMUsesLegacyTabletCalibration(session.machine.guest);
        session.legacyTabletObserved=NO;session.legacyTabletObservationAttempts=0;
        session.tigerUpdateIgnoresChecked=NO;session.tigerUpdateIgnoresFailures=0;
        session.automaticTabletTrim=VIMInitialTabletTrim(session.machine.guest,classicInstaller);
        session.tabletTrim=VIMConfiguredTabletTrim(session.machine.editableConfiguration,session.automaticTabletTrim);
        session.displayView.releaseWithControlOption=![session.machine.editableConfiguration[@"InputReleaseShortcut"] isEqual:@"command-option"];
        session.displayView.supportsRelativeMouseMode=[session supportsRelativeMouse];
        if(!failure) {
            session.displayView.relativeMouseModeObserver=^{[weakSelf selectPointerDevice];[weakSelf installWindowControls:weakSelf.task.running];};
            [session selectPointerDevice];
            [session installInputHandler];
        }
        if(!failure) {
            if(config[@"NetworkConnected"]&&![config[@"NetworkConnected"] boolValue])
                [session.control execute:@"set_link" arguments:@{@"name":@"ethernet",@"up":@NO} completion:^(id result,NSError *error){
                    if(error){VIMPresentError(error,session.window);return;}
                    [session.control execute:@"cont" arguments:@{} completion:^(id result,NSError *failure){if(failure)VIMPresentError(failure,session.window);}];
                }];
            // A newly opened guest accepts typing immediately, without requiring
            // a mouse click on its framebuffer first. Don't steal focus if the
            // user has already switched to another window during startup.
            if(openGLInprocess && !(config[@"NetworkConnected"]&&![config[@"NetworkConnected"] boolValue]))
                [session.control execute:@"cont" arguments:@{} completion:^(id result,NSError *error){
                    if(error)VIMPresentError(error,session.window);
                }];
            if(session.window.isKeyWindow){[session.window makeFirstResponder:session.displayView];[session.displayView captureInput];}
            if(session.bootToFirmwareOnStart) {
                session.firmwareBootStep=0;
                [session.firmwareBootTimer invalidate];
                BOOL seaBIOS=session.supportsSeaBIOSBootMenu;
                session.firmwareBootTimer=[NSTimer scheduledTimerWithTimeInterval:(seaBIOS?0.20:0.25) repeats:YES block:^(NSTimer *timer){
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
            [session refreshRunState];
            [session refreshGuestStatus];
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
            if(session.diagnosticDirectory) {
                NSDictionary *identity=@{@"Session":session.runtimeDirectory.lastPathComponent};
                [[NSJSONSerialization dataWithJSONObject:identity options:0 error:nil]
                    writeToFile:[session.diagnosticDirectory stringByAppendingPathComponent:@"Session.json"] atomically:YES];
            }
        }
    }];
    return YES;
}
- (void)connectControlWithCompletion:(void (^)(NSError *))completion {
    if(!self.task.running)return;
    __weak VIMSession *weakSelf=self;
    [self.control connectWithCompletion:^(NSError *error){
        VIMSession *session=weakSelf;if(!session.task.running)return;
        if(!error){completion(nil);return;}
        // Cold Rosetta startup / busy TCG can outlast the initial greeting.
        // Retry the same authenticated app-owned socket, not guest services.
        // Otherwise a visible installer can permanently have no input handler.
        session.status.stringValue=error.localizedDescription;
        [session.controlRetryTimer invalidate];
        session.controlRetryTimer=[NSTimer scheduledTimerWithTimeInterval:2 repeats:NO block:^(NSTimer *timer){
            [weakSelf connectControlWithCompletion:completion];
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
    BOOL independent=[@[@"capture",@"capture-window",@"window-state",@"inspect-hardware",@"guest-processes",@"guest-process-sample",@"installer-log",@"cursor-state",@"network-details",@"configuration",@"display-state",@"display-fingerprint",@"display-buffer-count",@"display-acquire-async",@"pointer-workload",@"key-workload",@"fullscreen",@"passthrough-opengl-release-bql",@"opengl-pirq-f-pic"] containsObject:command[@"Action"]?:@""];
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
        [self.displayView capturePNG:^(NSData *png){
            BOOL saved=[png writeToFile:[self.diagnosticDirectory stringByAppendingPathComponent:@"Frame.png"] atomically:YES];
            finish(@{@"Captured":@(saved)});
        }];return;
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
        }];return;
    }
    if([command[@"Action"] isEqual:@"fullscreen"]) {
        if(![command[@"Enabled"] isKindOfClass:NSNumber.class]){finish(@{@"Error":@"Choose fullscreen on or off."});return;}
        BOOL desired=[command[@"Enabled"] boolValue];
        if(((self.window.styleMask&NSWindowStyleMaskFullScreen)!=0)==desired) {
            finish(@{@"Changed":@NO,@"FullScreen":@(desired),@"Frame":self.displayView.frameDiagnostics?:@{}});return;
        }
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
    if([command[@"Action"] isEqual:@"network-details"]) {
        NSMutableDictionary *details=[[VIMSession networkDetailsForMachine:self.machine] mutableCopy];
        NSMutableArray *items=[NSMutableArray new];for(NSMenuItem *item in [self deviceMenuForKind:@"Network"].itemArray)if(!item.separatorItem)[items addObject:item.title];
        details[@"MenuItems"]=items;finish(details);return;
    }
    if([command[@"Action"] isEqual:@"configuration"]) {
        NSString *pane=command[@"Pane"];
        if(![@[@"General",@"Graphics",@"Network",@"Sound",@"File Sharing",@"Remote Login",@"Clipboard"] containsObject:pane]){finish(@{@"Error":@"Choose a supported configuration pane."});return;}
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
            [NSApp activateIgnoringOtherApps:YES];
            [self.window makeKeyAndOrderFront:nil];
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
            if([command[@"Action"] isEqual:@"usb-disconnect"])[self.usbAttached removeObjectForKey:identifier];
            else {if(!self.usbAttached)self.usbAttached=[NSMutableDictionary new];self.usbAttached[identifier]=selected[@"Name"];}
        }finish(error?@{@"Error":error.localizedDescription}:@{@"Attached":self.usbAttached?:@{}});};
        if([command[@"Action"] isEqual:@"usb-disconnect"]){[self.usbClient disconnectDevice:identifier control:self.control completion:done];return;}
        NSMutableArray *protected=[NSMutableArray arrayWithObjects:NSBundle.mainBundle.bundleURL,VIMLibraryLocation.rootURL,nil];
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
            // Developer harness can confirm only normal unmount, never force.
            if(mounted)VIMHostReleaseUSBDisks(selected,protected,NO,^(NSError *error){if(error)done(error);else connect();});
            else connect();
        });return;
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
        });return;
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
            });return;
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
        NSString *report=@{@"cpu":@"query-cpus-fast",@"pci":@"query-pci",@"media":@"query-block",@"network":@"x-query-network",@"interrupts":@"x-query-interrupt-controllers"}[command[@"Component"]?:@""];
        if(!report){finish(@{@"Error":@"Choose cpu, pci, network, interrupts, registers, serial, phy, or link-history."});return;}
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
        self.displayView.inputHandler(events);finish(@{@"Queued":@YES});return;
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
        self.guestStatus.stringValue=self.vmwareTools.connected?
            VIMLocalized(@"session.vmware-tools-connected", @"VMware Tools connected"):
            VIMLocalized(@"session.vmware-tools-disconnected", @"VMware Tools disconnected");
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
        }self.guestIPAddresses=addresses;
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
- (void)installInputHandler {
    __weak VIMSession *weakSelf=self;
    VIMInputCoalescer *coalescer=[self ensureInputCoalescer];
    self.displayView.inputHandler=^(NSArray *events){
        if(!weakSelf.task.running||weakSelf.inputCoalescer!=coalescer||weakSelf.isPaused||weakSelf.pauseTransitionPending)return;
        if(weakSelf.firmwareBootTimer) {
            for(NSDictionary *ev in events) {
                if([ev[@"type"] isEqual:@"key"]) {
                    [weakSelf.firmwareBootTimer invalidate];weakSelf.firmwareBootTimer=nil;break;
                }
            }
        }
        if([weakSelf.lastRunState isEqual:@"suspended"]) {
            if(weakSelf.wakePending)return;
            weakSelf.wakePending=YES;
            [weakSelf.control execute:@"system_wakeup" arguments:@{} completion:^(id result,NSError *error){
                weakSelf.wakePending=NO;
                if(!error) {
                    weakSelf.lastRunState=nil;
                    [weakSelf.displayView releasePressedKeys];
                    [weakSelf refreshRunState];
                } else weakSelf.status.stringValue=error.localizedDescription;
            }];
            return;
        }
        NSUInteger trim=weakSelf.tabletTrim;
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
        [coalescer enqueueEvents:events];
    };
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
- (VIMInputCoalescer *)ensureInputCoalescer {
    if(!self.inputCoalescer) {
        VIMInputCoalescer *coalescer=[VIMInputCoalescer new];
        uint32_t hz=self.displayView?[self.displayView currentHostRefreshHz]:120;
        if(hz>=24&&hz<=240)coalescer.minDispatchInterval=MAX(0.004,MIN(0.0167,1.0/(double)hz));
        __weak VIMSession *weakSelf=self;
        coalescer.dispatchHandler=^(NSArray<NSDictionary *> *dispatchEvents,void (^done)(void)){
            VIMSession *session=weakSelf;
            if(!session.task.running||session.isPaused){done();return;}
            void (^sendInput)(void)=^{
                VIMSession *session=weakSelf;
                if(!session.task.running||session.isPaused){done();return;}
                void (^observer)(CFTimeInterval,NSError *)=session.displayView.diagnosticInputObserver;
                CFTimeInterval inputQueued=observer?CACurrentMediaTime():0;
                [session.control execute:@"input-send-event" arguments:@{@"events":dispatchEvents} completion:^(id result,NSError *error){
                    if(observer)observer(inputQueued,error);
                    BOOL suppressPausedErr = (session.isPaused || session.pauseTransitionPending) &&
                        [error.localizedDescription localizedCaseInsensitiveContainsString:@"VM not running"];
                    if(error && session.task.running && !suppressPausedErr) {
                        session.status.stringValue=error.localizedDescription;
                    }
                    done();
                }];
            };
            // Until selection finishes, keep later events (especially the
            // matching button-up) behind the first press on the main thread.
            if(session.inputWaitingForPointer) {
                [session.inputWaitingForPointer addObject:sendInput];
                return;
            }
            // Guest USB PnP can activate usb-mouse after usb-tablet, stealing
            // button events. Ensure the active pointer matches the current mode
            // before delivering the first click after boot.
            if(!session.pointerDeviceSynced&&[session supportsRelativeMouse]&&!session.displayView.relativeMouseMode) {
                for(NSDictionary *event in dispatchEvents) {
                    if(![event[@"type"] isEqual:@"btn"]||![event[@"data"][@"down"] boolValue])continue;
                    session.pointerDeviceSynced=YES;
                    session.inputWaitingForPointer=[NSMutableArray arrayWithObject:sendInput];
                    [session selectPointerDeviceWithCompletion:^{[weakSelf flushInputWaitingForPointer];}];
                    return;
                }
            }
            sendInput();
        };
        self.inputCoalescer=coalescer;
    }
    return self.inputCoalescer;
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
static NSString *VIMVMwareToolsCacheDirectory(void) {
    return [NSHomeDirectory() stringByAppendingPathComponent:@"Library/Application Support/Virtual Intel Mac/GuestTools"];
}
static NSDictionary<NSString *,NSString *> *VIMVMwareToolsSpecForGuest(NSString *guest) {
    if(VIMIsXPWindowsGuest(guest)) {
        return @{
            @"filename":@"VMware-Tools-XP-winPreVista.iso",
            @"url":@"https://packages-prod.broadcom.com/tools/frozen/windows/winPreVista.iso",
            @"prefix":@"VMware-Tools-XP-winPreVista"
        };
    }
    if([guest isEqual:@"vista"]) {
        return @{
            @"filename":@"VMware-tools-windows-11.0.6-15940789.iso",
            @"url":@"https://packages-prod.broadcom.com/tools/releases/11.0.6/windows/VMware-tools-windows-11.0.6-15940789.iso",
            @"prefix":@"VMware-tools-windows-11."
        };
    }
    if([guest isEqual:@"win7"]||[guest isEqual:@"win8"]) {
        return @{
            @"filename":@"VMware-tools-windows-12.5.4-24964629.iso",
            @"url":@"https://packages-prod.broadcom.com/tools/releases/12.5.4/windows/VMware-tools-windows-12.5.4-24964629.iso",
            @"prefix":@"VMware-tools-windows-12."
        };
    }
    return @{
        @"filename":@"VMware-tools-windows-13.1.10-25901045.iso",
        @"url":@"https://packages-prod.broadcom.com/tools/releases/13.1.10/windows/VMware-tools-windows-13.1.10-25901045.iso",
        @"indexURL":@"https://packages-prod.broadcom.com/tools/releases/latest/windows/",
        @"prefix":@"VMware-tools-windows-13."
    };
}
static BOOL VIMIsValidLocalISOFile(NSString *path) {
    if(!path.length)return NO;
    BOOL isDir=NO;
    NSFileManager *fm=NSFileManager.defaultManager;
    if(![fm fileExistsAtPath:path isDirectory:&isDir]||isDir)return NO;
    NSDictionary *attrs=[fm attributesOfItemAtPath:path error:nil];
    return [attrs fileSize]>=(1024ULL*1024ULL);
}
static NSString *VIMWindowsVMwareToolsISOPathForGuest(NSString *guest) {
    if(!VIMIsWindowsGuest(guest))return nil;
    NSDictionary<NSString *,NSString *> *spec=VIMVMwareToolsSpecForGuest(guest);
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
static NSString *VIMWindowsXPVMwareToolsISOPath(void) {
    return VIMWindowsVMwareToolsISOPathForGuest(@"winxp");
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
    if(item.action==@selector(takeScreenshot:))return self.task.running&&!self.preparing;
    if(item.action==@selector(sendForceQuitKey:)||item.action==@selector(sendMenuShortcut:))return self.task.running&&!self.preparing&&!self.isPaused&&!self.pauseTransitionPending;
    if([@[@"undo:",@"cut:",@"copy:",@"paste:",@"selectAll:"] containsObject:NSStringFromSelector(item.action)])return self.task.running&&!self.isPaused&&!self.pauseTransitionPending;
    if(item.action==@selector(shutdown:))return self.task.running&&self.shutdownButton.enabled&&!self.preparing&&!self.shutdownRequested;
    if(item.action==@selector(forceStop:))return self.task.running;
    if(item.action==@selector(togglePause:)) {
        BOOL paused=self.isPaused;
        item.title=paused?VIMLocalized(@"menu.resume", @"Resume"):VIMLocalized(@"menu.pause", @"Pause");
        item.image=VIMSystemSymbolImage(paused?@"play.fill":@"pause.fill",item.title);
        item.state=paused?NSControlStateValueOn:NSControlStateValueOff;
        return self.task.running&&!self.preparing&&!self.shutdownRequested&&!self.forceResetRequested&&!self.pauseTransitionPending;
    }
    if(item.action==@selector(pauseMachine:)) {
        return self.task.running&&!self.isPaused&&!self.preparing&&!self.shutdownRequested&&!self.forceResetRequested&&!self.pauseTransitionPending;
    }
    if(item.action==@selector(resumeMachine:)) {
        return self.task.running&&self.isPaused&&!self.preparing&&!self.shutdownRequested&&!self.forceResetRequested&&!self.pauseTransitionPending;
    }
    if(item.action==@selector(toggleRelativeMouse:)) {
        item.state=self.displayView.relativeMouseMode?NSControlStateValueOn:NSControlStateValueOff;
        return self.task.running&&[self supportsRelativeMouse];
    }
    if(item.action==@selector(toggleUSBDevice:))return self.task.running&&self.shutdownButton.enabled;
    if(item.action==@selector(copyGuestIPAddress:))return self.task.running&&self.networkLinkConnected&&[self.guestIPAddresses containsObject:item.representedObject];
    if(item.action==@selector(ejectOpticalMedia:))return !self.mediaChangePending&&[self.class imageRecordForMachine:self.machine slot:[item.representedObject unsignedIntegerValue]]!=nil;
    if(item.action==@selector(installWindowsVMwareTools:)||item.action==@selector(insertXPWindowsVMwareToolsISO:)) {
        NSString *guest=self.machine.guest;
        NSString *dlKey=VIMVMwareToolsSpecForGuest(guest)[@"filename"]?:@"";
        return VIMIsWindowsGuest(guest)&&!self.mediaChangePending&&![VIMActiveVMwareToolsDownloads() containsObject:dlKey];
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
    if(item.action==@selector(showGuestDiagnostics:))return YES;
    BOOL idle=self.task.running&&!self.preparing&&!self.preparationRequested&&!self.guestPending&&!self.relaunchForGraphics;
    BOOL recorded=[NSFileManager.defaultManager fileExistsAtPath:[self.machine.URL URLByAppendingPathComponent:@"State/GuestInstallation.plist"].path];
    if(item.action==@selector(checkGraphicsSetup:))return idle&&recorded;
    if(item.action==@selector(finishGraphicsSetup:))return idle&&VIMIsModernGuest(self.machine.guest);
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
            NSString *toolsISO=VIMWindowsVMwareToolsISOPathForGuest(self.machine.guest);
            NSString *dlKey=VIMVMwareToolsSpecForGuest(self.machine.guest)[@"filename"]?:@"";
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
    if([kind isEqual:@"Keyboard"]) {
        NSArray *shortcuts=self.machine.windowsGuest?
            @[@[@"Ctrl–Alt–Delete",@[@"ctrl",@"alt",@"delete"]],
              @[@"Ctrl–Shift–Esc (Task Manager)",@[@"ctrl",@"shift",@"esc"]],
              @[@"Windows Key",@[@"meta_l"]],
              @[@"Alt–Tab",@[@"alt",@"tab"]],
              @[@"Alt–F4",@[@"alt",@"f4"]],
              @[@"Win–D (Desktop)",@[@"meta_l",@"d"]],
              @[@"Win–R (Run)",@[@"meta_l",@"r"]],
              @[@"Win–E (Explorer)",@[@"meta_l",@"e"]]]:
            @[@[@"Command–Option–Escape",@[@"meta_l",@"alt",@"esc"]],
            @[@"Command–Tab",@[@"meta_l",@"tab"]],@[@"Command–Space",@[@"meta_l",@"spc"]],
            @[@"Control–Command–Q",@[@"ctrl",@"meta_l",@"q"]],@[VIMLocalized(@"session.control-up-arrow", @"Control–Up Arrow"),@[@"ctrl",@"up"]],
            @[VIMLocalized(@"session.control-down-arrow", @"Control–Down Arrow"),@[@"ctrl",@"down"]],@[VIMLocalized(@"session.control-left-arrow", @"Control–Left Arrow"),@[@"ctrl",@"left"]],
            @[VIMLocalized(@"session.control-right-arrow", @"Control–Right Arrow"),@[@"ctrl",@"right"]],@[@"Shift–Command–3",@[@"shift",@"meta_l",@"3"]],
            @[@"Shift–Command–4",@[@"shift",@"meta_l",@"4"]],@[@"Shift–Command–5",@[@"shift",@"meta_l",@"5"]]];
        for(NSArray *shortcut in shortcuts)[self addDeviceItem:shortcut[0] action:@selector(sendMenuShortcut:) toMenu:menu].representedObject=shortcut[1];
        return;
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
    else if([@[@"CD/DVD",@"Network",@"Sound Output",@"Microphone",@"Keyboard",@"SharedFolders"] containsObject:kind])[self populateDeviceMenu:menu];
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
        self.usbClient.useUSB2Storage=[VIMSession windowsGuestUsesUSB2Storage:self.machine.guest];
        self.usbClient.useUSB2Only=[VIMSession windowsGuestUsesUSB2Only:self.machine.guest];
    }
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
            if(error)VIMPresentError(error,weakSelf.window);else [weakSelf.usbAttached removeObjectForKey:identifier];
        }];
        return;
    }
    NSMutableArray *protected=[NSMutableArray arrayWithObjects:NSBundle.mainBundle.bundleURL,VIMLibraryLocation.rootURL,nil];
    for(VIMSession *session in sessions.allValues)if(session.machine.URL)[protected addObject:session.machine.URL];
    NSError *failure=nil;NSDictionary *storage=VIMHostUSBStorageInfo(device,protected,&failure);
    if(!storage||[storage[@"Protected"] boolValue]){VIMPresentError(failure?:VIMSessionError(VIMLocalized(@"session.this-device-contains-virtual-intel-mac-a-virtual-mac-or", @"This device contains ChimeraVM, a virtual Mac, or its library and cannot be unmounted. Move those files to another drive first.")),self.window);return;}
    void (^connect)(void)=^{
        VIMSession *session=weakSelf;if(!session.task.running)return;
        session.usbOperationPending=YES;
        [session ensureUSBClient];
        [session.usbClient prepareWithCompletion:^(NSError *error){
            if(error||!weakSelf.task.running){weakSelf.usbOperationPending=NO;if(error)VIMPresentError(error,weakSelf.window);return;}
            [weakSelf.usbClient connectDevice:device processID:weakSelf.task.processIdentifier directory:weakSelf.runtimeDirectory control:weakSelf.control completion:^(NSError *captureError){
                weakSelf.usbOperationPending=NO;
                if(captureError)VIMPresentError(captureError,weakSelf.window);else weakSelf.usbAttached[identifier]=device[@"Name"];
            }];
        }];
    };
    void (^requestAccess)(void (^)(void))=^(void (^next)(void)){
        weakSelf.usbOperationPending=YES;
        VIMHostRequestUSBStorageAccess(device,protected,^(NSError *error){
            weakSelf.usbOperationPending=NO;
            if(error){VIMPresentError(error,weakSelf.window);return;}
            if(weakSelf.task.running)next();
        });
    };
    if(![storage[@"MountedVolumes"] count]){requestAccess(connect);return;}
    NSAlert *alert=[NSAlert new];alert.messageText=[NSString stringWithFormat:VIMLocalized(@"session.connect-to-this-virtual-mac", @"Connect “%@” to this virtual Mac?"),device[@"Name"]];
    alert.informativeText=VIMLocalized(@"session.its-disks-must-first-be-unmounted-from-this-mac-save", @"Its disks must first be unmounted from this Mac. Save your work on this device before continuing. They’ll be available to the virtual Mac instead.");
    [alert addButtonWithTitle:VIMLocalized(@"session.unmount-and-connect", @"Unmount and Connect")];[alert addButtonWithTitle:VIMLocalized(@"common.cancel", @"Cancel")];[alert addButtonWithTitle:VIMLocalized(@"session.force-unmount", @"Force Unmount…")];
    VIMPresentAlert(alert,self.window,^(NSModalResponse response){
        if(response==NSAlertSecondButtonReturn)return;
        void (^unmount)(BOOL)=^(BOOL force){
            requestAccess(^{
                weakSelf.usbOperationPending=YES;
                [weakSelf releaseUSBDisks:device protected:protected force:force completion:^{connect();}];
            });
        };
        if(response==NSAlertFirstButtonReturn){unmount(NO);return;}
        NSAlert *confirm=[NSAlert new];confirm.messageText=[NSString stringWithFormat:VIMLocalized(@"session.force-unmount-2", @"Force unmount “%@”?"),device[@"Name"]];
        confirm.informativeText=VIMLocalized(@"session.unsaved-changes-on-this-device-may-be-lost-close-apps", @"Unsaved changes on this device may be lost. Close apps using it first if possible.");
        [confirm addButtonWithTitle:VIMLocalized(@"session.force-unmount-and-connect", @"Force Unmount and Connect")];[confirm addButtonWithTitle:VIMLocalized(@"common.cancel", @"Cancel")];
        VIMPresentAlert(confirm,weakSelf.window,^(NSModalResponse answer){if(answer==NSAlertFirstButtonReturn)unmount(YES);});
    });
}
- (void)releaseUSBDisks:(NSDictionary *)device protected:(NSArray *)protected force:(BOOL)force completion:(void (^)(void))completion {
    __weak VIMSession *weakSelf=self;
    VIMHostReleaseUSBDisks(device,protected,force,^(NSError *error){
        VIMSession *session=weakSelf;session.usbOperationPending=NO;
        if(!error){completion();return;}
        if(force){VIMPresentError(error,session.window);return;}
        NSAlert *alert=[NSAlert new];alert.messageText=[NSString stringWithFormat:VIMLocalized(@"session.couldn-t-be-unmounted", @"“%@” couldn’t be unmounted"),device[@"Name"]];
        alert.informativeText=VIMLocalized(@"session.close-apps-using-this-device-and-try-again-or-force", @"Close apps using this device and try again, or force unmount it to connect it to the virtual Mac. Forcing an unmount can lose unsaved changes on the device.");
        [alert addButtonWithTitle:VIMLocalized(@"common.cancel", @"Cancel")];[alert addButtonWithTitle:VIMLocalized(@"session.force-unmount-and-connect", @"Force Unmount and Connect")];
        VIMPresentAlert(alert,session.window,^(NSModalResponse answer){
            if(answer==NSAlertSecondButtonReturn&&weakSelf.task.running) {
                weakSelf.usbOperationPending=YES;
                [weakSelf releaseUSBDisks:device protected:protected force:YES completion:completion];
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
    if(!self.windowsRetinaEnabled)return 1.0;
    CGFloat backing=self.window.backingScaleFactor;
    if(backing<=0)backing=self.window.screen.backingScaleFactor;
    if(backing<=0)backing=NSScreen.mainScreen.backingScaleFactor;
    return backing>0?backing:1.0;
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
    if(![self.machine saveSettings:@{@"RetinaEnabled":@(next),@"DisplayMode":next?@"retina":@"scaled"} error:&error]) {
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
- (BOOL)dynamicResolutionEnabled {
    return VIMWindowsPreferenceEnabled(self.machine.editableConfiguration,@"AutoFitEnabled");
}
- (NSString *)displayRefreshRate {
    NSString *v=self.machine.editableConfiguration[@"DisplayRefreshRate"];
    return [v isKindOfClass:NSString.class]?v:@"auto";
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
    uint32_t mhz=VIMConfiguredRefreshRateMHz(self.machine.editableConfiguration,self.window.screen?:NSScreen.mainScreen);
    self.displayView.targetRefreshRateHz=(mhz+500)/1000;
    uint32_t effectiveHz=[self.displayView currentHostRefreshHz];
    [self.vmwareTools setHostRefreshHz:effectiveHz];
    if(mhz!=self.lastRequestedRefreshMHz) {
        self.lastRequestedRefreshMHz=mhz;
        [self.displayConnection requestRefreshRateMHz:mhz];
    }
    [self.displayView updateWindowVisibility];
}
- (NSString *)displayScalingFilter {return VIMDisplayScalingFilter(self.machine.editableConfiguration);}
+ (void)displayScalingPreferencesChangedForMachine:(VIMMachine *)machine {
    VIMSession *session=sessions[SessionKey(machine)];
    session.displayView.nearestNeighborScaling=[session.displayScalingFilter isEqual:@"nearest"];
}
+ (void)displayRefreshPreferencesChangedForMachine:(VIMMachine *)machine {
    VIMSession *session=sessions[SessionKey(machine)];
    [session syncWindowsRefreshRate];
}
+ (void)windowsDisplayPreferencesChangedForMachine:(VIMMachine *)machine {
    VIMSession *session=sessions[SessionKey(machine)];
    if(session&&session.machine.windowsGuest) {
        session.displayMode=session.windowsRetinaEnabled?@"retina":@"scaled";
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
+ (void)inputPreferencesChangedForMachine:(VIMMachine *)machine {
    VIMSession *session=sessions[SessionKey(machine)];
    if(!session)return;
    [session.displayView releaseInputCapture];
    session.tabletTrim=VIMConfiguredTabletTrim(machine.editableConfiguration,session.automaticTabletTrim);
    session.displayView.releaseWithControlOption=![machine.editableConfiguration[@"InputReleaseShortcut"] isEqual:@"command-option"];
}
- (void)changeDisplayScalingFilter:(NSMenuItem *)sender {
    NSString *filter=sender.representedObject;
    if(![@[@"linear",@"nearest"] containsObject:filter])return;
    NSError *error=nil;
    if(![self.machine saveSettings:@{@"DisplayScalingFilter":filter} error:&error]){VIMPresentError(error,self.window);return;}
    [VIMSession displayScalingPreferencesChangedForMachine:self.machine];
}
- (void)applyDisplayMode:(NSString *)mode completion:(void (^)(NSDictionary *,NSError *))completion {
    if(![@[@"space",@"retina",@"scaled"] containsObject:mode]){completion(nil,VIMSessionError(VIMLocalized(@"session.choose-more-space-retina-or-scaled", @"Choose More Space, Retina or Scaled.")));return;}
    if([mode isEqual:@"retina"]&&!self.supportsRetinaDisplay){completion(nil,VIMSessionError(VIMLocalized(@"session.this-version-of-mac-os-x-supports-more-space-and", @"This version of Mac OS X supports More Space and Scaled, but not Retina resolution.")));return;}
    NSError *error=nil;
    NSDictionary *settings=@{@"DisplayMode":mode,@"RetinaEnabled":@(![mode isEqual:@"scaled"])};
    if(!self.task.running) {
        if(![self.machine saveSettings:settings error:&error]){completion(nil,error);return;}
        self.displayMode=mode;self.retinaEnabled=![mode isEqual:@"scaled"];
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
                    VIMLocalized(@"session.restart-this-virtual-mac-once-to-finish-enabling-retina-display", @"Restart this virtual Mac once to finish enabling Retina display modes."):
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
    void (^save)(NSError *)=^(NSError *failure){
        NSError *error=failure;
        if(!error)[machine saveCollectionEdit:VIMImageSlotEdit(slot,expected,path) error:&error];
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
- (void)ensureImageDevice:(NSUInteger)slot completion:(void (^)(NSError *))completion {
    if(!slot||[self.imageDevices containsObject:@(slot)]){completion(nil);return;}
    NSString *transport=[NSString stringWithFormat:@"image-usb-%lu",(unsigned long)slot];
    NSString *backend=[NSString stringWithFormat:@"image-backend-%lu",(unsigned long)slot];
    // QMP blockdev-add creates a media node, not an empty BlockBackend.
    // QEMU's fixed native drive_add command creates that removable backend;
    // no shell, user-supplied monitor text or filename is passed through HMP.
    NSString *add=[NSString stringWithFormat:@"drive_add 0 id=%@,if=none,media=disk,readonly=on",backend];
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
          [self.control execute:@"device_add" arguments:@{@"driver":@"usb-bot",@"id":transport,@"bus":VIMImageUSBBus(self.machine.guest),@"port":@(port).stringValue} completion:^(id result,NSError *failure){
            // Explicit root ports avoid QEMU silently adding its USB1 hub on
            // the last free port. Only retry actual occupied-port errors.
            if(failure&&port<VIMImageUSBPort(self.machine.guest,VIMImageSlotCount-1)&&[failure.localizedDescription containsString:@"not found (in use?)"]){claimPort(port+1);return;}
            claimPort=nil;
            if(failure){finish(failure);return;}
            transportCreated=YES;
            [self.control execute:@"device_add" arguments:@{@"driver":@"scsi-hd",@"id":VIMImageSlotDevice(slot,@"raw"),
                @"bus":[transport stringByAppendingString:@".0"],@"drive":backend,
                @"removable":@YES,@"logical_block_size":@512,@"physical_block_size":@512} completion:^(id result,NSError *failure){
                if(failure){finish(failure);return;}
                // Hot-plugged usb-bot stays detached until its child is ready.
                [self.control execute:@"qom-set" arguments:@{@"path":[@"/machine/peripheral/" stringByAppendingString:transport],@"property":@"attached",@"value":@YES}
                    completion:^(id result,NSError *failure){finish(failure);}];
            }];
          }];
        };claimPort(VIMImageUSBPort(self.machine.guest,1));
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
        if(!slot){self.insertedMediaPath=file;self.insertedMediaFormat=kind;}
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
    [self ensureImageDevice:slot completion:^(NSError *failure){
        if(failure){finish(failure);return;}
        insert(path,format,^(NSError *error){if(!error)record(path,format);finish(error);});
    }];
}
- (void)chooseOpticalMedia:(id)sender {[VIMSession chooseOpticalMediaForMachine:self.machine window:self.window];}
- (void)ejectOpticalMedia:(NSMenuItem *)sender {[VIMSession ejectImageForMachine:self.machine slot:[sender.representedObject unsignedIntegerValue] window:self.window];}
- (void)installWindowsVMwareTools:(id)sender {[VIMSession installVMwareToolsForMachine:self.machine window:self.window];}
- (void)insertXPWindowsVMwareToolsISO:(id)sender {[self installWindowsVMwareTools:sender];}
+ (void)installVMwareToolsForMachine:(VIMMachine *)machine window:(nullable NSWindow *)window {
    if(!machine||!VIMIsWindowsGuest(machine.guest))return;
    void (^attachISO)(NSString *)=^(NSString *toolsISO){
        if(!toolsISO.length)return;
        NSString *resolved=toolsISO.stringByResolvingSymlinksInPath;
        NSString *current=[VIMSession connectedOpticalMediaForMachine:machine];
        if(current.length&&[current.stringByResolvingSymlinksInPath isEqual:resolved]) {
            NSAlert *alert=[NSAlert new];
            alert.messageText=VIMLocalized(@"session.install-vmware-tools", @"Install VMware Tools");
            alert.informativeText=VIMLocalized(@"session.vmware-tools-already-mounted", @"VMware Tools disc is already inserted. Open the CD/DVD drive in Windows and run setup.exe or setup64.exe.");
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

    NSString *existingISO=VIMWindowsVMwareToolsISOPathForGuest(machine.guest);
    if(existingISO.length) {
        attachISO(existingISO);
        return;
    }

    NSDictionary<NSString *,NSString *> *spec=VIMVMwareToolsSpecForGuest(machine.guest);
    NSString *fallbackName=spec[@"filename"];
    NSString *fallbackURL=spec[@"url"];
    NSString *indexURL=spec[@"indexURL"];
    if(!fallbackName.length||!fallbackURL.length)return;
    if([VIMActiveVMwareToolsDownloads() containsObject:fallbackName])return;
    [VIMActiveVMwareToolsDownloads() addObject:fallbackName];

    void (^startDownload)(NSURL *,NSString *)=^(NSURL *dlURL,NSString *destName){
        VIMVMwareToolsDownloader *dl=[VIMVMwareToolsDownloader new];
        dl.downloadKey=fallbackName;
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
- (void)ensureLiveTier3State {
    if(!self.processHashQueue) {
        dispatch_queue_attr_t attr=dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL,QOS_CLASS_UTILITY,0);
        self.processHashQueue=dispatch_queue_create("com.aotianneo.chimeravm.live-proc-hashes",attr);
    }
    if(!self.processHashLock)self.processHashLock=[[NSLock alloc] init];
    if(!self.processPageHashCache)self.processPageHashCache=[NSMutableDictionary dictionary];
    if(!self.processPageHashInFlight)self.processPageHashInFlight=[NSMutableSet set];
    if(!self.liveProcessTierOverrides)self.liveProcessTierOverrides=[NSMutableDictionary dictionary];
    if(!self.sessionTier3BoostedExes)self.sessionTier3BoostedExes=[NSMutableSet set];
    if(!self.sessionTier3BoostingExes)self.sessionTier3BoostingExes=[NSMutableSet set];
    if(!self.prevHotPageHitsByExe)self.prevHotPageHitsByExe=[NSMutableDictionary dictionary];
    if(!self.hotProcessDetector)self.hotProcessDetector=[[VIMHotProcessDetector alloc] init];
    if(!self.sessionIgnoredTier3Exes) {
        self.sessionIgnoredTier3Exes=[NSMutableSet set];
        NSString *key=[@"VIMTier3IgnoredProcesses-" stringByAppendingString:(self.machine.configuration[@"Identifier"]?:self.machine.name?:@"VM")];
        NSArray *saved=[NSUserDefaults.standardUserDefaults arrayForKey:key];
        for(id item in saved) {
            if([item isKindOfClass:NSString.class]&&[(NSString *)item length]) {
                [self.sessionIgnoredTier3Exes addObject:[(NSString *)item lowercaseString]];
            }
        }
    }
}
- (void)configureLiveHVDBTControlInEnvironment:(NSMutableDictionary *)environment {
    [self ensureLiveTier3State];
    if(!self.runtimeDirectory.length)return;
    NSString *ctlPath=[self.runtimeDirectory stringByAppendingPathComponent:@"hvdbt-ctl"];
    self.liveControlPath=ctlPath;
    self.liveControlSeq=1;
    self.liveActiveMaxTier=3;
    self.liveTierScope=@"priority";
    self.liveTier3Enabled=YES;
    self.lastLiveHVDBTStatus=@{};
    [self.liveProcessTierOverrides removeAllObjects];
    [self.sessionTier3BoostedExes removeAllObjects];
    [self.sessionTier3BoostingExes removeAllObjects];
    [self.prevHotPageHitsByExe removeAllObjects];
    [self.hotProcessDetector reset];
    self.hasPrevLiveCPU=NO;
    self.lastQemuHostCPUPercent=0.0;
    self.lastEnrichedGuestProcesses=@[];

    [VIMLiveHVDBTControl writeControlFileAtPath:ctlPath
                                            seq:self.liveControlSeq
                                        maxTier:self.liveActiveMaxTier
                                          scope:self.liveTierScope
                                       t3Enable:self.liveTier3Enabled
                                 prioReloadPath:nil
                                          error:NULL];
    environment[@"LC_HVDBT_LIVE_CTL"]=ctlPath;
    NSString *t3Opt=[VIMAOTOptimizerController resolvedTier3OptimizerScriptPath];
    if(t3Opt.length)environment[@"LC_HVDBT_TIER3_OPT"]=t3Opt;
    NSString *llvmBin=[VIMAOTOptimizerController resolvedLLVMBinPath];
    if(llvmBin.length)environment[@"LC_HVDBT_LLVM_BIN"]=llvmBin;
}
- (NSString *)resolvedDiskImagePath {
    NSDictionary *cfg=self.machine.configuration?:@{};
    NSString *diskCfg=[cfg[@"Disk"] isKindOfClass:NSString.class]?cfg[@"Disk"]:@"";
    if(!diskCfg.length)return @"";
    if([cfg[@"DiskExternal"] isEqual:@YES]&&diskCfg.isAbsolutePath)return diskCfg;
    return [self.machine.URL.path stringByAppendingPathComponent:diskCfg];
}
- (void)startLiveTier3Telemetry {
    [self ensureLiveTier3State];
    [self.liveTier3PollTimer invalidate];
    self.liveTier3PollTimer=nil;
    if(!self.liveControlPath.length)return;
    __weak VIMSession *weakSelf=self;
    self.liveTier3PollTimer=[NSTimer scheduledTimerWithTimeInterval:2.0 repeats:YES block:^(NSTimer *timer) {
        (void)timer;
        [weakSelf pollLiveTier3Telemetry];
    }];
    self.liveTier3PollTimer.tolerance=0.25;
}
- (void)sampleLiveQemuCPUPercent {
    if(!self.task.running) {
        self.lastQemuHostCPUPercent=0.0;
        self.hasPrevLiveCPU=NO;
        return;
    }
    pid_t pid=self.task.processIdentifier;
    if(pid<=0)return;
    struct rusage_info_v4 ri;
    memset(&ri,0,sizeof(ri));
    if(proc_pid_rusage(pid,RUSAGE_INFO_V4,(rusage_info_t *)&ri)!=0)return;
    double now=CACurrentMediaTime();
    if(self.hasPrevLiveCPU&&now>self.prevLiveCPUTime+0.1) {
        static mach_timebase_info_data_t tb;
        static dispatch_once_t once;
        dispatch_once(&once,^{ mach_timebase_info(&tb); });
        double dt=now-self.prevLiveCPUTime;
        uint64_t dUser=(ri.ri_user_time>=self.prevLiveCPUUserTicks)?(ri.ri_user_time-self.prevLiveCPUUserTicks):0;
        uint64_t dSys=(ri.ri_system_time>=self.prevLiveCPUSysTicks)?(ri.ri_system_time-self.prevLiveCPUSysTicks):0;
        double nsScale=(tb.denom>0)?((double)tb.numer/(double)tb.denom):1.0;
        double cpuSec=((double)(dUser+dSys)*nsScale)/1e9;
        self.lastQemuHostCPUPercent=fmax(0.0,(cpuSec/dt)*100.0);
    }
    self.prevLiveCPUTime=now;
    self.prevLiveCPUUserTicks=ri.ri_user_time;
    self.prevLiveCPUSysTicks=ri.ri_system_time;
    self.hasPrevLiveCPU=YES;
}
- (void)scheduleProcessPageHashScanForExecutable:(NSString *)exeName {
    if(!exeName.length||!self.machine.windowsGuest)return;
    NSString *low=exeName.lowercaseString;
    NSString *diskPath=[self resolvedDiskImagePath];
    if(!diskPath.length||![NSFileManager.defaultManager fileExistsAtPath:diskPath])return;

    [self.processHashLock lock];
    BOOL cached=(self.processPageHashCache[low]!=nil);
    BOOL inFlight=[self.processPageHashInFlight containsObject:low];
    if(!cached&&!inFlight) {
        [self.processPageHashInFlight addObject:low];
    }
    [self.processHashLock unlock];
    if(cached||inFlight)return;

    NSString *nameCopy=[exeName copy];
    __weak VIMSession *weakSelf=self;
    dispatch_async(self.processHashQueue,^{
        uint64_t *ownH=NULL,*sysH=NULL;
        size_t ownN=0,sysN=0;
        char **mods=NULL;
        size_t modN=0;
        int rc=VIMGuestDiskExtractProcessPageHashes(diskPath.fileSystemRepresentation,
                                                    nameCopy.UTF8String,
                                                    &ownH,&ownN,
                                                    &sysH,&sysN,
                                                    &mods,&modN);
        NSMutableSet<NSNumber *> *ownSet=[NSMutableSet setWithCapacity:ownN];
        NSMutableSet<NSNumber *> *sysSet=[NSMutableSet setWithCapacity:sysN];
        NSMutableArray<NSString *> *modArr=[NSMutableArray arrayWithCapacity:modN];
        if(rc==0) {
            for(size_t i=0;i<ownN;i++)[ownSet addObject:@(ownH[i])];
            for(size_t i=0;i<sysN;i++)[sysSet addObject:@(sysH[i])];
            for(size_t i=0;i<modN;i++) {
                if(mods[i]&&mods[i][0])[modArr addObject:@(mods[i])];
            }
        }
        VIMGuestFreeProcessPageHashes(ownH,sysH,mods,modN);
        NSDictionary *entry=@{@"own":[ownSet copy],@"sys":[sysSet copy],@"modules":[modArr copy]};
        VIMSession *s=weakSelf;
        if(!s)return;
        [s.processHashLock lock];
        s.processPageHashCache[low]=entry;
        [s.processPageHashInFlight removeObject:low];
        [s.processHashLock unlock];
    });
}
- (NSArray<NSDictionary<NSString *, id> *> *)enrichedGuestProcessesWithAOTPath:(NSString *)aotPath {
    [self ensureLiveTier3State];
    NSArray *raw=self.vmwareTools.runningGuestApplications?:@[];
    if(!raw.count)return @[];

    NSDictionary<NSNumber *, NSDictionary<NSString *, NSNumber *> *> *hist=
        aotPath.length?[VIMAOTOptimizerController inspectAOTPageHistogramAtPath:aotPath]:@{};
    NSDictionary<NSString *, id> *liveStatus=self.lastLiveHVDBTStatus;
    NSArray *prioList=[VIMPerformanceMonitorController resolvedPriorityExecutablesForConfiguration:(self.machine.editableConfiguration?:self.machine.configuration)];
    NSMutableDictionary<NSString *, NSString *> *prioLevelByLower=[NSMutableDictionary dictionary];
    for(id item in prioList) {
        if(![item isKindOfClass:NSDictionary.class])continue;
        if(item[@"Enabled"]&&![item[@"Enabled"] boolValue])continue;
        NSString *nm=[item[@"Name"] isKindOfClass:NSString.class]?item[@"Name"]:@"";
        if(!nm.length)continue;
        NSString *lvl=[item[@"Level"] isKindOfClass:NSString.class]?item[@"Level"]:@"max";
        prioLevelByLower[nm.lowercaseString]=lvl;
    }

    NSMutableArray<NSMutableDictionary<NSString *, id> *> *enriched=[NSMutableArray arrayWithCapacity:raw.count];
    NSMutableDictionary<NSString *, NSNumber *> *activityWeightByLower=[NSMutableDictionary dictionary];
    double totalActivityWeight=0.0;
    BOOL anyExplicitCPU=NO;

    for(id item in raw) {
        if(![item isKindOfClass:NSDictionary.class])continue;
        NSMutableDictionary<NSString *, id> *proc=[(NSDictionary *)item mutableCopy];
        NSString *name=[proc[@"name"] isKindOfClass:NSString.class]?proc[@"name"]:@"";
        if(!name.length)continue;
        NSString *low=name.lowercaseString;

        [self.processHashLock lock];
        NSDictionary *cached=self.processPageHashCache[low];
        [self.processHashLock unlock];
        if(!cached) {
            [self scheduleProcessPageHashScanForExecutable:name];
        }

        NSSet<NSNumber *> *ownHashes=cached[@"own"]?:[NSSet set];
        NSSet<NSNumber *> *sysHashes=cached[@"sys"]?:[NSSet set];
        NSArray<NSString *> *ownMods=cached[@"modules"]?:@[];

        NSDictionary<NSString *, id> *attr=[VIMLiveHVDBTControl attributeProcessStatsForOwnHashes:ownHashes
                                                                                        sysHashes:sysHashes
                                                                                       ownModules:ownMods
                                                                                     aotHistogram:hist
                                                                                       liveStatus:liveStatus];
        [proc addEntriesFromDictionary:attr];

        NSString *prioLvl=prioLevelByLower[low]?:@"";
        proc[@"priority_level"]=prioLvl;
        BOOL boosting=[self.sessionTier3BoostingExes containsObject:low];
        BOOL sessionBoosted=[self.sessionTier3BoostedExes containsObject:low];
        proc[@"tier3_boosting"]=@(boosting);

        NSNumber *overrideTier=self.liveProcessTierOverrides[low];
        NSInteger assignedTier=2;
        if(overrideTier) {
            assignedTier=overrideTier.integerValue;
        } else if(sessionBoosted||boosting||[prioLvl isEqualToString:@"tier3"]||
                  [attr[@"aot_t3"] unsignedLongLongValue]>0||[attr[@"live_t3_loops"] unsignedLongLongValue]>0) {
            assignedTier=3;
        }
        proc[@"assigned_tier"]=@(assignedTier);

        // Reflect active per-process override or priority tier in optimization tags cleanly.
        NSMutableArray<NSString *> *opts=[proc[@"optimizations"] mutableCopy]?:[NSMutableArray array];
        if(assignedTier==1) {
            if(![opts containsObject:@"Tier-1 Cap"])[opts insertObject:@"Tier-1 Cap" atIndex:0];
        } else if(assignedTier==3&&![opts containsObject:@"Tier-3 LLVM"]) {
            [opts insertObject:(boosting?@"Tier-3 Boosting":@"Tier-3 LLVM") atIndex:0];
        } else if([prioLvl isEqualToString:@"max"]&&![opts containsObject:@"T2-Max"]) {
            [opts insertObject:@"T2-Max" atIndex:0];
        }
        proc[@"optimizations"]=[opts copy];

        id explicitCPU=proc[@"cpu_percent"]?:proc[@"cpuPercent"];
        if([explicitCPU isKindOfClass:NSNumber.class]&&[(NSNumber *)explicitCPU doubleValue]>0.0) {
            anyExplicitCPU=YES;
            proc[@"cpu_percent"]=explicitCPU;
        } else {
            uint64_t curHits=[attr[@"live_aot_hits"] unsignedLongLongValue];
            uint64_t prevHits=[self.prevHotPageHitsByExe[low] unsignedLongLongValue];
            uint64_t deltaHits=(curHits>=prevHits)?(curHits-prevHits):curHits;
            self.prevHotPageHitsByExe[low]=@(curHits);
            double w=(double)deltaHits
                   +(double)[attr[@"live_t3_loops"] unsignedLongLongValue]*12.0
                   +(double)[attr[@"live_t2_loops"] unsignedLongLongValue]*6.0;
            if(w>0.0&&![VIMHotProcessDetector isSystemNoiseProcessName:name]) {
                activityWeightByLower[low]=@([activityWeightByLower[low] doubleValue]+w);
                totalActivityWeight+=w;
            }
        }
        [enriched addObject:proc];
    }

    if(!anyExplicitCPU&&self.lastQemuHostCPUPercent>=1.0&&totalActivityWeight>0.0) {
        for(NSMutableDictionary<NSString *, id> *proc in enriched) {
            NSString *low=[proc[@"name"] lowercaseString];
            NSNumber *w=activityWeightByLower[low];
            if(w&&w.doubleValue>0.0) {
                double share=(w.doubleValue/totalActivityWeight)*self.lastQemuHostCPUPercent;
                proc[@"cpu_percent"]=@(share);
            }
        }
    }
    self.lastEnrichedGuestProcesses=[enriched copy];
    return self.lastEnrichedGuestProcesses;
}
- (void)pollLiveTier3Telemetry {
    if(!self.task.running||!self.liveControlPath.length)return;
    [self ensureLiveTier3State];
    [self sampleLiveQemuCPUPercent];

    NSDictionary *status=[VIMLiveHVDBTControl readStatusFileForControlPath:self.liveControlPath];
    if(status) {
        self.lastLiveHVDBTStatus=status;
        if([status[@"active_max_tier"] isKindOfClass:NSNumber.class]) {
            NSInteger t=[status[@"active_max_tier"] integerValue];
            if(t>=1&&t<=3)self.liveActiveMaxTier=t;
        }
        if([status[@"tier_scope"] isKindOfClass:NSString.class]) {
            self.liveTierScope=status[@"tier_scope"];
        }
        if([status[@"t3_enable"] isKindOfClass:NSNumber.class]) {
            self.liveTier3Enabled=[status[@"t3_enable"] boolValue];
        }
    }

    if(self.machine.windowsGuest&&self.vmwareTools.connected) {
        if(!self.vmwareTools.runningGuestApplications.count||self.lastQemuHostCPUPercent>=20.0) {
            [self.vmwareTools refreshGuestAppInfo];
        }
    }

    NSString *aotPath=[self.machine.URL.path stringByAppendingPathComponent:
        [NSString stringWithFormat:@"State/%@-hvdbt.aot",self.machine.guest?:@"vm"]];
    NSArray<NSDictionary<NSString *, id> *> *procs=[self enrichedGuestProcessesWithAOTPath:aotPath];

    // Check sustained hot process suggestion (NEVER auto-promotes unasked processes!).
    if(self.machine.windowsGuest&&procs.count&&self.window.isVisible) {
        NSMutableSet<NSString *> *boosted=[self.sessionTier3BoostedExes mutableCopy];
        NSArray *prioList=[VIMPerformanceMonitorController resolvedPriorityExecutablesForConfiguration:(self.machine.editableConfiguration?:self.machine.configuration)];
        for(id item in prioList) {
            if(![item isKindOfClass:NSDictionary.class])continue;
            if(item[@"Enabled"]&&![item[@"Enabled"] boolValue])continue;
            if([item[@"Level"] isEqualToString:@"tier3"]&&[item[@"Name"] isKindOfClass:NSString.class]) {
                [boosted addObject:[(NSString *)item[@"Name"] lowercaseString]];
            }
        }
        for(NSString *low in self.liveProcessTierOverrides) {
            if(self.liveProcessTierOverrides[low].integerValue==3)[boosted addObject:low];
        }
        BOOL llvmOK=[[VIMAOTOptimizerController sharedController] llvmAvailable];
        NSDictionary *candidate=[self.hotProcessDetector evaluateProcesses:procs
                                                               atTimestamp:CACurrentMediaTime()
                                                               boostedExes:boosted
                                                               ignoredExes:self.sessionIgnoredTier3Exes
                                                            promptsEnabled:self.machine.tier3HotProcessPromptsEnabled
                                                             llvmAvailable:llvmOK
                                                             bubbleVisible:self.tier3SuggestionPopover.isShown];
        if(candidate) {
            NSString *exe=candidate[@"name"];
            double pct=[candidate[@"cpu_percent"] doubleValue];
            if(exe.length)[self presentTier3SuggestionForProcess:exe cpuPercent:pct];
        }
    }
}
- (nullable NSView *)findPerformanceToolbarViewInSubtree:(NSView *)root
                                            skipSubtree:(nullable NSView *)skipView
                                               perfItem:(nullable NSToolbarItem *)perfItem
                                            outSubRect:(NSRect *)outSubRect {
    if(!root||root==skipView||root.hidden)return nil;
    if([root isKindOfClass:VIMDeviceToolbarControl.class]) {
        VIMDeviceToolbarControl *ctrl=(VIMDeviceToolbarControl *)root;
        NSInteger idx=NSNotFound;
        for(NSUInteger i=0;i<ctrl.items.count;i++) {
            if([ctrl.items[i].itemIdentifier isEqualToString:@"GuestPerformance"]) {
                idx=(NSInteger)i;break;
            }
        }
        if(idx!=NSNotFound&&idx<ctrl.segmentCount) {
            CGFloat totalW=0;
            for(NSInteger i=0;i<ctrl.segmentCount;i++) {
                CGFloat sw=[ctrl widthForSegment:i];
                totalW+=(sw>0?sw:32.0);
            }
            CGFloat scale=(totalW>0&&NSWidth(ctrl.bounds)>0)?(NSWidth(ctrl.bounds)/totalW):1.0;
            CGFloat x=0;
            for(NSInteger i=0;i<idx;i++) {
                CGFloat sw=[ctrl widthForSegment:i];
                x+=(sw>0?sw:32.0)*scale;
            }
            CGFloat w=([ctrl widthForSegment:idx]>0?[ctrl widthForSegment:idx]:32.0)*scale;
            if(outSubRect)*outSubRect=NSMakeRect(x,0,w,NSHeight(ctrl.bounds));
            return ctrl;
        }
    }
    if([root isKindOfClass:NSControl.class]&&[(NSControl *)root action]==@selector(showPerformanceMonitor:)) {
        if(outSubRect)*outSubRect=root.bounds;
        return root;
    }
    if([root isKindOfClass:NSSegmentedControl.class]&&perfItem) {
        NSSegmentedControl *seg=(NSSegmentedControl *)root;
        NSString *tip=perfItem.toolTip?:@"";
        NSString *lbl=perfItem.label?:@"";
        for(NSInteger i=0;i<seg.segmentCount;i++) {
            NSString *st=[seg toolTipForSegment:i]?:@"";
            NSString *sl=[seg labelForSegment:i]?:@"";
            if((tip.length&&[st isEqualToString:tip])||(lbl.length&&([sl isEqualToString:lbl]||[st containsString:lbl]))) {
                CGFloat segW=NSWidth(seg.bounds)/MAX((NSInteger)1,seg.segmentCount);
                if(outSubRect)*outSubRect=NSMakeRect(i*segW,0,segW,NSHeight(seg.bounds));
                return seg;
            }
        }
    }
    if(perfItem.toolTip.length&&[root.toolTip isEqualToString:perfItem.toolTip]) {
        if(outSubRect)*outSubRect=root.bounds;
        return root;
    }
    for(NSView *sub in root.subviews) {
        NSRect r=NSZeroRect;
        NSView *found=[self findPerformanceToolbarViewInSubtree:sub skipSubtree:skipView perfItem:perfItem outSubRect:&r];
        if(found) {
            if(outSubRect)*outSubRect=r;
            return found;
        }
    }
    return nil;
}
- (nullable NSView *)findControlWithAction:(SEL)action inSubtree:(NSView *)root skipSubtree:(nullable NSView *)skipView {
    if(!root||root==skipView||root.hidden)return nil;
    if([root isKindOfClass:NSControl.class]&&[(NSControl *)root action]==action)return root;
    for(NSView *sub in root.subviews) {
        NSView *hit=[self findControlWithAction:action inSubtree:sub skipSubtree:skipView];
        if(hit)return hit;
    }
    return nil;
}
- (NSRect)performanceMonitorToolbarAnchorRectInScreen {
    NSWindow *win=self.window;
    if(!win)return NSZeroRect;
    [win.contentView.superview layoutSubtreeIfNeeded];

    // 1. Direct VIMDeviceToolbarControl lookup on macOS 13..15
    for(NSToolbarItem *item in win.toolbar.items) {
        if([item.view isKindOfClass:VIMDeviceToolbarControl.class]) {
            NSRect subRect=NSZeroRect;
            NSView *v=[self findPerformanceToolbarViewInSubtree:item.view skipSubtree:nil perfItem:self.performanceMonitorToolbarItem outSubRect:&subRect];
            if(v&&!NSIsEmptyRect(subRect)) {
                NSRect inWin=[v convertRect:subRect toView:nil];
                return [win convertRectToScreen:inWin];
            }
        }
    }

    // 2. Native toolbar view hierarchy walk (macOS 26.0+/27.x & standalone items)
    NSView *themeFrame=win.contentView.superview;
    if(themeFrame) {
        NSRect subRect=NSZeroRect;
        NSView *found=[self findPerformanceToolbarViewInSubtree:themeFrame
                                                    skipSubtree:win.contentView
                                                       perfItem:self.performanceMonitorToolbarItem
                                                     outSubRect:&subRect];
        if(found&&!NSIsEmptyRect(subRect)) {
            NSRect inWin=[found convertRect:subRect toView:nil];
            return [win convertRectToScreen:inWin];
        }
        // Fallback when devices group is collapsed: anchor to Expand or Settings button
        NSView *fallback=[self findControlWithAction:@selector(toggleDeviceToolbar:) inSubtree:themeFrame skipSubtree:win.contentView]
                      ?: [self findControlWithAction:@selector(configureMachine:) inSubtree:themeFrame skipSubtree:win.contentView];
        if(fallback&&!NSIsEmptyRect(fallback.bounds)) {
            NSRect inWin=[fallback convertRect:fallback.bounds toView:nil];
            return [win convertRectToScreen:inWin];
        }
    }

    NSRect wf=win.frame;
    return NSMakeRect(NSMaxX(wf)-180.0,NSMaxY(wf)-34.0,32.0,24.0);
}
- (void)presentTier3SuggestionForProcess:(NSString *)exeName cpuPercent:(double)cpuPercent {
    if(!self.window||!exeName.length)return;
    [self ensureLiveTier3State];
    if(!self.tier3SuggestionPopover) {
        self.tier3SuggestionPopover=[[VIMTier3SuggestionPopover alloc] init];
        __weak VIMSession *weakSelf=self;
        self.tier3SuggestionPopover.anchorRectProvider=^NSRect {
            VIMSession *s=weakSelf;
            return s?[s performanceMonitorToolbarAnchorRectInScreen]:NSZeroRect;
        };
        self.tier3SuggestionPopover.onBoostNow=^(NSString *exe) {
            [weakSelf promoteRunningProcessToTier3:exe persistAlways:NO completion:nil];
        };
        self.tier3SuggestionPopover.onBoostAlways=^(NSString *exe) {
            [weakSelf promoteRunningProcessToTier3:exe persistAlways:YES completion:nil];
        };
        self.tier3SuggestionPopover.onIgnore=^(NSString *exe) {
            [weakSelf ignoreTier3PromptForProcess:exe];
        };
    }
    NSRect anchor=[self performanceMonitorToolbarAnchorRectInScreen];
    [self.tier3SuggestionPopover showRelativeToAnchorRectInScreen:anchor
                                                     parentWindow:self.window
                                                      processName:exeName
                                                       cpuPercent:cpuPercent];
}
- (BOOL)setLiveExecutionTier:(NSInteger)tier scope:(NSString *)scope {
    [self ensureLiveTier3State];
    if(!self.liveControlPath.length)return NO;
    NSInteger clamped=MAX((NSInteger)1,MIN((NSInteger)3,tier));
    NSString *normScope=[scope isEqualToString:@"all"]?@"all":@"priority";
    uint64_t nextSeq=self.liveControlSeq+1;
    BOOL t3En=(clamped>=3);
    BOOL forceT3=(t3En && [normScope isEqualToString:@"all"]);
    if(![VIMLiveHVDBTControl writeControlFileAtPath:self.liveControlPath
                                                seq:nextSeq
                                            maxTier:clamped
                                              scope:normScope
                                           t3Enable:t3En
                                            forceT3:forceT3
                                     prioReloadPath:nil
                                              error:NULL]) {
        return NO;
    }
    self.liveControlSeq=nextSeq;
    self.liveActiveMaxTier=clamped;
    self.liveTierScope=normScope;
    self.liveTier3Enabled=t3En;
    [self.performanceMonitor noteSessionStateChanged];
    return YES;
}
- (void)ignoreTier3PromptForProcess:(NSString *)exeName {
    if(!exeName.length)return;
    [self ensureLiveTier3State];
    NSString *low=exeName.lowercaseString;
    [self.sessionIgnoredTier3Exes addObject:low];
    NSString *key=[@"VIMTier3IgnoredProcesses-" stringByAppendingString:(self.machine.configuration[@"Identifier"]?:self.machine.name?:@"VM")];
    [NSUserDefaults.standardUserDefaults setObject:self.sessionIgnoredTier3Exes.allObjects forKey:key];
}
- (void)rebuildAndReloadLivePriorityPagesWithReason:(NSString *)reason
                                         completion:(nullable void (^)(BOOL ok,NSDictionary *_Nullable details))completion {
    [self ensureLiveTier3State];
    NSString *diskPath=[self resolvedDiskImagePath];
    NSString *ctlPath=[self.liveControlPath copy];
    if(!self.task.running||!ctlPath.length) {
        if(completion)completion(NO,@{@"error":@"vm_not_running_or_no_live_ctl"});
        return;
    }

    // Build merged (exeName -> hvprio tier 1..5) list:
    // Priority List entries + session Tier-3 boosts + explicit per-process drag-and-drop tier overrides.
    NSMutableArray<NSString *> *names=[NSMutableArray array];
    NSMutableArray<NSNumber *> *tierNums=[NSMutableArray array];
    NSMutableDictionary<NSString *, NSNumber *> *indexByLower=[NSMutableDictionary dictionary];

    NSArray *resolvedPrio=[VIMPerformanceMonitorController resolvedPriorityExecutablesForConfiguration:(self.machine.editableConfiguration?:self.machine.configuration)];
    for(id item in resolvedPrio) {
        if(![item isKindOfClass:NSDictionary.class])continue;
        if(item[@"Enabled"]&&![item[@"Enabled"] boolValue])continue;
        NSString *nm=[item[@"Name"] isKindOfClass:NSString.class]?item[@"Name"]:@"";
        if(!nm.length)continue;
        NSString *low=nm.lowercaseString;
        if(indexByLower[low])continue;
        if(names.count>=128)break;
        indexByLower[low]=@(names.count);
        [names addObject:nm];
        [tierNums addObject:@([VIMLiveHVDBTControl hvprioTierForPriorityLevel:item[@"Level"]])];
    }
    for(NSString *low in self.sessionTier3BoostedExes) {
        NSNumber *idx=indexByLower[low];
        if(idx) {
            tierNums[idx.unsignedIntegerValue]=@(VIM_HVPRIO_TIER_LIVE3);
        } else if(names.count<128) {
            indexByLower[low]=@(names.count);
            [names addObject:low];
            [tierNums addObject:@(VIM_HVPRIO_TIER_LIVE3)];
        }
    }
    for(NSString *low in self.liveProcessTierOverrides) {
        NSInteger ov=self.liveProcessTierOverrides[low].integerValue;
        uint8_t hvTier=[VIMLiveHVDBTControl hvprioTierForLiveOverrideTier:ov];
        NSNumber *idx=indexByLower[low];
        if(idx) {
            tierNums[idx.unsignedIntegerValue]=@(hvTier);
        } else if(names.count<128) {
            indexByLower[low]=@(names.count);
            [names addObject:low];
            [tierNums addObject:@(hvTier)];
        }
    }

    self.launchedPriorityExecutables=[VIMPerformanceMonitorController environmentStringForPriorityExecutables:resolvedPrio];
    NSString *stateDir=[self.machine.URL.path stringByAppendingPathComponent:@"State"];
    NSString *guestName=self.machine.guest?:@"vm";
    uint64_t nextSeq=self.liveControlSeq+1;
    self.liveControlSeq=nextSeq;
    NSString *outBin=[stateDir stringByAppendingPathComponent:
        [NSString stringWithFormat:@"%@-priority-pages.bin",guestName]];
    NSInteger maxTier=self.liveActiveMaxTier>0?self.liveActiveMaxTier:3;
    NSString *scope=self.liveTierScope.length?self.liveTierScope:@"priority";
    BOOL t3En=(maxTier>=3);

    __weak VIMSession *weakSelf=self;
    dispatch_async(self.processHashQueue,^{
        size_t matchedExes=0,hashedPages=0;
        int rc=-1;
        double ms=0.0;
        if(diskPath.length&&[NSFileManager.defaultManager fileExistsAtPath:diskPath]) {
            [NSFileManager.defaultManager createDirectoryAtPath:stateDir withIntermediateDirectories:YES attributes:nil error:nil];
            const char *cNames[128];
            uint8_t cTiers[128];
            size_t cnt=MIN((size_t)128,names.count);
            for(size_t i=0;i<cnt;i++) {
                cNames[i]=names[i].UTF8String;
                cTiers[i]=(uint8_t)tierNums[i].unsignedCharValue;
            }
            CFAbsoluteTime t0=CFAbsoluteTimeGetCurrent();
            rc=VIMGuestDiskExtractPriorityPageHashes(diskPath.fileSystemRepresentation,
                                                     cNames,cTiers,cnt,
                                                     outBin.fileSystemRepresentation,
                                                     &matchedExes,&hashedPages);
            ms=(CFAbsoluteTimeGetCurrent()-t0)*1000.0;
        }
        NSError *ctlErr=nil;
        BOOL wroteCtl=NO;
        if(rc==0) {
            BOOL forceT3=(t3En && [scope isEqualToString:@"all"]);
            wroteCtl=[VIMLiveHVDBTControl writeControlFileAtPath:ctlPath
                                                             seq:nextSeq
                                                         maxTier:maxTier
                                                           scope:scope
                                                        t3Enable:t3En
                                                         forceT3:forceT3
                                                  prioReloadPath:outBin
                                                           error:&ctlErr];
        }
        dispatch_async(dispatch_get_main_queue(),^{
            VIMSession *s=weakSelf;
            if(!s)return;
            [s.sessionTier3BoostingExes removeAllObjects];
            if(wroteCtl) {
                s.lastLivePrioSidecarPath=outBin;
                [s.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] Live priority reload (%@): seq=%llu matched_exes=%zu hashed_pages=%zu (%.1f ms)\n",
                    reason?:@"live", (unsigned long long)nextSeq, matchedExes, hashedPages, ms] dataUsingEncoding:NSUTF8StringEncoding]];
            }
            [s.performanceMonitor noteSessionStateChanged];
            if(completion) {
                completion(wroteCtl,@{
                    @"seq":@(nextSeq),
                    @"matched_exes":@(matchedExes),
                    @"hashed_pages":@(hashedPages),
                    @"extract_ms":@(ms),
                    @"prio_reload":outBin?:@"",
                    @"status":s.lastLiveHVDBTStatus?:@{},
                });
            }
        });
    });
}
- (void)promoteRunningProcessToTier3:(NSString *)exeName
                       persistAlways:(BOOL)persistAlways
                          completion:(nullable void (^)(BOOL ok,NSDictionary *_Nullable details))completion {
    if(!exeName.length) {
        if(completion)completion(NO,@{@"error":@"empty_process_name"});
        return;
    }
    NSString *low=exeName.lowercaseString;
    if(persistAlways) {
        NSArray *defaults=[VIMPerformanceMonitorController defaultPriorityExecutables];
        NSDictionary *expected=nil;
        for(NSDictionary *entry in self.machine.editableConfiguration[@"PriorityExecutables"]?:defaults)
            if([VIMEntryIdentity(@"PriorityExecutables",entry[@"Name"]) isEqual:low]){expected=entry;break;}
        NSDictionary *patch=@{@"Name":expected[@"Name"]?:exeName,@"Enabled":@YES,@"Level":@"tier3"};
        NSError *error=nil;
        if(![self.machine saveCollectionEdit:VIMPriorityEdit(defaults,expected,patch) error:&error]) {
            if(completion)completion(NO,@{@"error":error.localizedDescription?:@"priority_save_failed"});
            else VIMPresentError(error,self.window);
            return;
        }
    }

    [self ensureLiveTier3State];
    [self.sessionTier3BoostedExes addObject:low];
    [self.sessionTier3BoostingExes addObject:low];
    self.liveProcessTierOverrides[low]=@3;
    if(self.liveActiveMaxTier<3)self.liveActiveMaxTier=3;
    self.liveTier3Enabled=YES;

    [self.performanceMonitor noteSessionStateChanged];
    [self rebuildAndReloadLivePriorityPagesWithReason:[NSString stringWithFormat:@"promote-t3:%@",exeName]
                                           completion:completion];
}
- (void)setLiveTier:(NSInteger)tier
         forProcess:(NSString *)exeName
         completion:(nullable void (^)(BOOL ok,NSDictionary *_Nullable details))completion {
    if(!exeName.length||tier<1||tier>3) {
        if(completion)completion(NO,@{@"error":@"invalid_process_or_tier"});
        return;
    }
    [self ensureLiveTier3State];
    NSString *low=exeName.lowercaseString;
    self.liveProcessTierOverrides[low]=@(tier);
    if(tier==3) {
        [self.sessionTier3BoostedExes addObject:low];
        [self.sessionTier3BoostingExes addObject:low];
        if(self.liveActiveMaxTier<3)self.liveActiveMaxTier=3;
        self.liveTier3Enabled=YES;
    } else {
        [self.sessionTier3BoostedExes removeObject:low];
        [self.sessionTier3BoostingExes removeObject:low];
    }
    [self.performanceMonitor noteSessionStateChanged];
    [self rebuildAndReloadLivePriorityPagesWithReason:[NSString stringWithFormat:@"set-proc-tier:%@=%ld",exeName,(long)tier]
                                           completion:completion];
}
- (void)reloadPriorityExecutablesLive {
    [self rebuildAndReloadLivePriorityPagesWithReason:@"priority-list-edit" completion:nil];
}
- (IBAction)showPerformanceMonitor:(nullable id)sender {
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
    uint32_t tier3Blocks=0;
    [VIMAOTOptimizerController inspectAOTCacheAtPath:aotPath totalBlocks:NULL tier2Blocks:NULL pinnedBlocks:NULL tier3Blocks:&tier3Blocks];
    if(self.task.running&&self.liveControlPath.length) {
        NSDictionary *freshStatus=[VIMLiveHVDBTControl readStatusFileForControlPath:self.liveControlPath];
        if(freshStatus)self.lastLiveHVDBTStatus=freshStatus;
    }
    NSDictionary *liveStatus=self.lastLiveHVDBTStatus?:@{};
    NSInteger activeMaxTier=[liveStatus[@"active_max_tier"] isKindOfClass:NSNumber.class]
        ?[liveStatus[@"active_max_tier"] integerValue]
        :(self.liveActiveMaxTier>0?self.liveActiveMaxTier:3);
    NSString *liveScope=[liveStatus[@"tier_scope"] isKindOfClass:NSString.class]
        ?liveStatus[@"tier_scope"]
        :(self.liveTierScope.length?self.liveTierScope:@"priority");
    BOOL liveT3En=[liveStatus[@"t3_enable"] isKindOfClass:NSNumber.class]
        ?[liveStatus[@"t3_enable"] boolValue]
        :self.liveTier3Enabled;
    NSArray<NSDictionary<NSString *, id> *> *enrichedProcs=[self enrichedGuestProcessesWithAOTPath:aotPath];
    return @{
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
        @"x87Mode":VIMX87Mode(cfg),
        @"aotCachePath":aotPath,
        @"tier3_blocks":@(tier3Blocks),
        @"auto_tier3_idle_ac":@(self.machine.autoTier3AOTOnIdleAC),
        @"tier3_hot_prompts_enabled":@(self.machine.tier3HotProcessPromptsEnabled),
        @"priorityPagesPath":prioPagesPath,
        @"sessionLogPath":logPath,
        @"diskImagePath":diskPath,
        @"diskImageFormat":diskFormat,
        @"displayPerf":disp?:@{},
        @"displayScalePercent":@(scalePct),
        @"vmtoolsConnected":@(self.vmwareTools.connected),
        @"tcloApps":self.vmwareTools.identifiedTCLOApps?:@[],
        @"guestProcesses":enrichedProcs?:@[],
        @"guestAppInfoPublishTime":self.vmwareTools.guestAppInfoPublishTime?:@"",
        @"guestIPs":self.guestIPAddresses?:@[],
        @"relativeMouse":@(self.displayView.relativeMouseMode),
        @"launchedPriorityExecutables":self.launchedPriorityExecutables?:@"",
        @"liveControlPath":self.liveControlPath?:@"",
        @"liveHVDBTStatus":liveStatus,
        @"liveActiveMaxTier":@(activeMaxTier),
        @"liveTierScope":liveScope,
        @"liveTier3Enabled":@(liveT3En),
    };
}
- (void)performanceMonitorRefreshGuestProcesses {
    [self.vmwareTools refreshGuestAppInfo];
}
- (BOOL)performanceMonitorSetLiveExecutionTier:(NSInteger)tier scope:(NSString *)scope {
    return [self setLiveExecutionTier:tier scope:scope];
}
- (void)performanceMonitorPromoteProcessToTier3:(NSString *)exeName persistAlways:(BOOL)persistAlways {
    [self promoteRunningProcessToTier3:exeName persistAlways:persistAlways completion:nil];
}
- (void)performanceMonitorSetLiveTier:(NSInteger)tier forProcess:(NSString *)exeName {
    [self setLiveTier:tier forProcess:exeName completion:nil];
}
- (void)performanceMonitorReloadPriorityExecutablesLive {
    [self reloadPriorityExecutablesLive];
}
- (void)performanceMonitorIgnoreTier3PromptForProcess:(NSString *)exeName {
    [self ignoreTier3PromptForProcess:exeName];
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
    if(!self.task.running||!self.control||self.isPaused||self.pauseTransitionPending||self.shutdownRequested||self.forceResetRequested)return;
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
    if(!self.task.running||!self.control||!self.isPaused||self.pauseTransitionPending||self.shutdownRequested||self.forceResetRequested)return;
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
- (BOOL)windowShouldClose:(NSWindow *)sender {
    [self.displayView releaseInputCapture];
    if(self.networkStarting){[self cleanUp];return YES;}
    if(!self.task.running)return YES;
    NSAlert *alert=[NSAlert new];alert.messageText=VIMLocalized(@"session.close-this-mac-s-window", @"Close this Mac’s window?");
    VIMSetAppAlertIcon(alert);
    alert.informativeText=VIMLocalized(@"session.keep-it-running-in-the-background-or-shut-down-macos", @"Keep it running in the background, or shut down macOS. Save your work inside this Mac before shutting down. You can return to it from the library.");
    [alert addButtonWithTitle:VIMLocalized(@"session.keep-running", @"Keep Running")];[alert addButtonWithTitle:VIMLocalized(@"menu.shut-down", @"Shut Down")];[alert addButtonWithTitle:VIMLocalized(@"common.cancel", @"Cancel")];
    [alert beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse result){
        if(result==NSAlertFirstButtonReturn){[self.window orderOut:nil];[self.displayView updateWindowVisibility];[self updateVMActivity];}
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
- (void)shutdown:(id)sender {
    if(!self.task.running||self.shutdownRequested||self.preparing)return;
    self.relaunchForGraphics=NO;
    self.forceResetRequested=NO;self.shutdownRequested=YES;self.shutdownButton.enabled=NO;[self.displayView releasePressedKeys];
    if(self.machine.windowsGuest) {
        self.guestStatus.stringValue=VIMLocalized(@"session.asking-windows-to-shut-down", @"Asking Windows to shut down…");
        void (^powerdown)(void)=^{
            [self.control execute:@"system_powerdown" arguments:@{} completion:^(id result,NSError *error){
                if(!self.task.running)return;
                if(error){self.shutdownRequested=NO;self.shutdownButton.enabled=YES;}
                self.guestStatus.stringValue=error?VIMLocalized(@"session.windows-shutdown-unconfirmed", @"Shutdown has not been confirmed. Wait for Windows to finish, or use Force Stop if it is unresponsive."):[NSString stringWithFormat:VIMLocalized(@"session.is-shutting-down", @"%@ is shutting down…"),VIMOperatingSystemName(self.machine.guest)];
            }];
        };
        if([self.lastRunState isEqual:@"paused"]||[self.lastRunState isEqual:@"suspended"]) {
            [self.control execute:[self.lastRunState isEqual:@"paused"]?@"cont":@"system_wakeup" arguments:@{} completion:^(id result,NSError *error){
                if(error){self.shutdownRequested=NO;self.shutdownButton.enabled=YES;VIMPresentError(error,self.window);return;}
                powerdown();
            }];
        } else powerdown();
        return;
    }
    self.guestStatus.stringValue=VIMLocalized(@"session.asking-macos-to-shut-down", @"Asking macOS to shut down…");
    void (^request)(void)=^{[self.guestAgent connectWithCompletion:^(NSError *connectionError){
        if(!self.task.running)return;
        if(connectionError) {
            self.shutdownRequested=NO;self.shutdownButton.enabled=YES;
            // The agent can disappear before QMP reports guest shutdown. A
            // transport error is not proof that tools are missing, and a
            // modal alert here can outlive an otherwise successful shutdown.
            self.guestStatus.stringValue=VIMLocalized(@"session.the-shutdown-request-couldn-t-be-confirmed-this-mac-may", @"The shutdown request couldn’t be confirmed. This Mac may already be shutting down. If it stays on, choose Shut Down inside the virtual Mac, or use Force Stop.");
            self.guestStatus.toolTip=connectionError.localizedDescription;
            [self.log writeData:[[NSString stringWithFormat:@"\n[ChimeraVM] Shutdown connection: %@\n",connectionError.localizedDescription] dataUsingEncoding:NSUTF8StringEncoding]];
            return;
        }
        [self.guestAgent requestShutdownWithCompletion:^(NSError *error){
            if(!self.task.running)return;
            // Do not send a second shutdown or an ACPI sleep request after an
            // ambiguous agent disconnect. The task's exit is the completion.
            self.guestStatus.stringValue=error?VIMLocalized(@"session.shutdown-has-not-been-confirmed-wait-for-your-virtual-mac", @"Shutdown has not been confirmed. Wait for your virtual Mac to finish, or use Force Stop if it is unresponsive."):[NSString stringWithFormat:VIMLocalized(@"session.is-shutting-down", @"%@ is shutting down…"),VIMOperatingSystemName(self.machine.guest)];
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
        self.forceResetRequested=NO;self.relaunchToFirmware=NO;self.relaunchForGraphics=NO;self.relaunchForGuestReboot=NO;self.shutdownRequested=YES;VIMForceTerminateTask(self.task);
    };
    if(VIMSkipsDevelopmentPowerConfirmation()){stop();return;}
    NSAlert *alert=[NSAlert new];alert.messageText=VIMLocalized(@"session.force-stop-this-mac", @"Force stop this Mac?");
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
        if(!session.task.running||generation!=session.inputGeneration)return;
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
- (NSError *)cleanUp {
    self.previewSetupNotice=NO;
    [self dismissSetupNotice];
    void (^waitingCompletion)(NSError *)=self.pendingHostConnectionCompletion;
    self.pendingHostConnectionURL=nil;self.pendingHostConnectionCompletion=nil;
    if(waitingCompletion)waitingCompletion(VIMSessionError(VIMLocalized(@"session.the-virtual-mac-stopped-before-the-connection-could-open-start", @"The virtual Mac stopped before the connection could open. Start it and try again.")));
    [self.controlRetryTimer invalidate];self.controlRetryTimer=nil;
    [self.firmwareBootTimer invalidate];self.firmwareBootTimer=nil;self.bootToFirmwareOnStart=NO;
    self.bootPolicyPending=NO;self.bootPolicyCheckedBoot=nil;self.mojaveAppPolicyBoot=nil;
    self.networkStarting=NO;[self.networkClient stop];self.networkClient=nil;self.guestIPAddresses=nil;
    [self.usbClient stop];self.usbClient=nil;self.usbOperationPending=NO;self.usbAttached=nil;
    [self.smbService stop];self.smbService=nil;
    [self.clipboard stop];self.clipboard=nil;self.clipboardPending=NO;self.clipboardConfiguredBoot=nil;
    [self.powerBridge stop];self.powerBridge=nil;self.powerConfiguredBoot=nil;self.powerRetryAfter=nil;
    self.sleepActivity=nil;
    self.guestComputeActive=NO;
    [self.performanceMonitor noteSessionStateChanged];
    if(!self.task.running&&self.machine)[[VIMAOTOptimizerController sharedController] noteMachineDidStop:self.machine];
    [self.vmActivityLock lock];
    if(self.vmActivity){id token=self.vmActivity;self.vmActivity=nil;[NSProcessInfo.processInfo endActivity:token];}
    [self.vmActivityLock unlock];
    self.displaySelectedBoot=nil;self.displaySelectionRetryAfter=nil;self.displayPolicyRestartRequired=NO;
    self.hostAssemblyDisplayBootstrap=NO;
    [self.handoffTimer invalidate];self.handoffTimer=nil;
    [self.liveTier3PollTimer invalidate];self.liveTier3PollTimer=nil;
    [self.tier3SuggestionPopover dismissAnimated:NO];
    self.lastLiveHVDBTStatus=@{};
    self.hasPrevLiveCPU=NO;self.lastQemuHostCPUPercent=0.0;
    [self.liveProcessTierOverrides removeAllObjects];
    [self.sessionTier3BoostedExes removeAllObjects];
    [self.sessionTier3BoostingExes removeAllObjects];
    [self.prevHotPageHitsByExe removeAllObjects];
    [self.hotProcessDetector reset];
    [self.guestTimer invalidate];self.guestTimer=nil;[self.guestAgent close];
    [self.statusTimer invalidate];self.statusTimer=nil;
    [self.resizeTimer invalidate];self.resizeTimer=nil;
    [self.vmwareTools stop];self.vmwareTools=nil;
    [self removeFileTransferHUD];
    if(self.screenParamsObserver){[NSNotificationCenter.defaultCenter removeObserver:self.screenParamsObserver];self.screenParamsObserver=nil;}
    if(self.windowScreenObserver){[NSNotificationCenter.defaultCenter removeObserver:self.windowScreenObserver];self.windowScreenObserver=nil;}
    self.inputGeneration++;
    self.inputWaitingForPointer=nil;
    [self.inputCoalescer reset];self.inputCoalescer=nil;
    self.lastRunState=nil;self.pauseTransitionPending=NO;self.statusPending=NO;self.runStateQueryFailed=NO;
    self.pointerDeviceSynced=NO;
    self.displayView.inputHandler=nil;
    self.displayView.relativeMouseModeObserver=nil;
    self.displayView.vsyncTickHandler=nil;
    self.displayView.windowVisibilityChanged=nil;
    self.displayView.mouseFocusChanged=nil;
    self.displayView.clipboardPasteRequested=nil;
    self.displayView.dragEnteredHandler=nil;
    self.displayView.dragUpdatedHandler=nil;
    self.displayView.dragExitedHandler=nil;
    self.displayView.dragDropHandler=nil;
    self.displayConnection.computeStateHandler=nil;
    [self.displayConnection stop];[self.displayView discardFrameStorage];
    [self.control close];[self.log closeFile];self.log=nil;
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
        unlink([self.runtimeDirectory stringByAppendingPathComponent:@"hvdbt-ctl"].fileSystemRepresentation);
        unlink([self.runtimeDirectory stringByAppendingPathComponent:@"hvdbt-ctl.status"].fileSystemRepresentation);
        rmdir(self.runtimeDirectory.fileSystemRepresentation);
    }
    self.liveControlPath=nil;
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
    [self.displayView updateWindowVisibility];
    [self updateVMActivity];
    if(self.machine.windowsGuest&&self.task.running) {
        [self.vmwareTools setWindowFocused:YES];
        [self.vmwareTools syncHostClipboardIfNeeded];
    }
}
- (void)windowDidResignKey:(NSNotification *)notification {
    [self.displayView releasePressedKeys];
    [self.displayView updateWindowVisibility];
    [self updateVMActivity];
    if(self.machine.windowsGuest&&self.task.running) {
        [self.vmwareTools requestGuestClipboard];
        [self.vmwareTools setWindowFocused:NO];
    }
}
- (void)windowDidBecomeMain:(NSNotification *)notification { [self.displayView updateWindowVisibility];[self updateVMActivity]; }
- (void)windowDidResignMain:(NSNotification *)notification { [self.displayView updateWindowVisibility];[self updateVMActivity]; }
- (void)windowDidMiniaturize:(NSNotification *)notification { [self.displayView updateWindowVisibility];[self updateVMActivity]; }
- (void)windowDidDeminiaturize:(NSNotification *)notification { [self.displayView updateWindowVisibility];[self updateVMActivity]; }
- (void)windowDidChangeOcclusionState:(NSNotification *)notification { [self.displayView updateWindowVisibility];[self updateVMActivity]; }
- (void)windowDidChangeScreen:(NSNotification *)notification {
    [self syncWindowsRefreshRate];
    [self.displayView updateWindowVisibility];
    [self scheduleResize];
}
- (void)windowDidResize:(NSNotification *)notification {
    if(self.machine.windowsGuest&&self.window.inLiveResize)return;
    [self scheduleResize];
}
- (void)windowDidChangeBackingProperties:(NSNotification *)notification { [self scheduleResize]; }
- (void)windowDidEndLiveResize:(NSNotification *)notification { [self scheduleResize]; }
- (NSApplicationPresentationOptions)window:(NSWindow *)window willUseFullScreenPresentationOptions:(NSApplicationPresentationOptions)options {
    return options|NSApplicationPresentationAutoHideToolbar|NSApplicationPresentationAutoHideMenuBar;
}
- (void)scheduleResize {
    if(!self.resizeArmed||self.displayModePending||self.hostAssemblyDisplayBootstrap)return;
    if(self.machine.windowsGuest&&!self.dynamicResolutionEnabled)return;
    [self.resizeTimer invalidate];
    __weak VIMSession *weakSelf=self;
    NSTimeInterval delay=self.machine.windowsGuest?0.20:0.15;
    self.resizeTimer=[NSTimer scheduledTimerWithTimeInterval:delay repeats:NO block:^(NSTimer *timer){
        VIMSession *session=weakSelf;
        if(!session.task.running)return;
        if(session.machine.windowsGuest) {
            if(timer!=session.resizeTimer||!session.dynamicResolutionEnabled)return;
            CGFloat factor=session.windowsEffectiveBackingScale;
            NSSize pixels=[session windowsRequestedPixelSizeForFactor:factor];
            [session requestWindowsResolution:pixels];
            [session syncWindowsDisplayScalingExplicit:NO forPixelSize:pixels factor:factor];
            return;
        }
        BOOL retina=[session.displayMode isEqual:@"retina"];
        CGFloat factor=retina?2:(session.retinaEnabled?session.window.backingScaleFactor:1);
        NSSize pixels=VIMRequestedGuestPixelSizeWithin(session.displayView.bounds.size,factor,
            session.machine.preMetalGuest,retina,session.openGLLargeResizeReady,session.machine.guestDisplayMaxWidth);
        if(NSEqualSizes(pixels,session.lastRequestedSize))return;
        session.lastRequestedSize=pixels;
        [session.displayConnection requestWidth:pixels.width height:pixels.height
            density:session.machine.preMetalGuest?(retina?2:1):0];
    }];
}
@end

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
    NSString *partPath=[self.destinationPath stringByAppendingString:@".part"];
    [fm removeItemAtPath:partPath error:nil];
    if(![fm moveItemAtURL:location toURL:[NSURL fileURLWithPath:partPath] error:&fsError]) {
        [self finishWithPath:nil error:fsError];
        return;
    }
    NSError *fmtError=nil;
    if(!VIMIsValidLocalISOFile(partPath)||!VIMOpticalImageFormat(partPath,&fmtError)) {
        [fm removeItemAtPath:partPath error:nil];
        [self finishWithPath:nil error:VIMSessionError([NSString stringWithFormat:
            VIMLocalized(@"session.vmware-tools-download-failed", @"Couldn’t download VMware Tools (%@). You can also place the ISO in ~/Downloads and try again."),
            fmtError.localizedDescription?:@"Invalid ISO image"])];
        return;
    }
    [fm removeItemAtPath:self.destinationPath error:nil];
    if(![fm moveItemAtPath:partPath toPath:self.destinationPath error:&fsError]) {
        [fm removeItemAtPath:partPath error:nil];
        [self finishWithPath:nil error:fsError];
        return;
    }
    [self finishWithPath:self.destinationPath.stringByResolvingSymlinksInPath error:nil];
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
