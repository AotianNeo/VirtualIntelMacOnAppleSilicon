#import "VIMD3DMetalAppleDownloader.h"
#import "VIMLocalization.h"
#import <WebKit/WebKit.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static NSString *const kVIMAppleEvalEnvURLString =
    @"https://developer.apple.com/download/all/?q=Evaluation%20environment%20for%20Windows%20games";
static NSString *const kVIMAppleGPTKURLString =
    @"https://developer.apple.com/download/all/?q=game%20porting%20toolkit";

static const uint64_t kVIMWatcherQuietWindowNs = 1500000000ULL; // 1.5s unchanged size & mtime

static BOOL VIMIsAllowedAppleURL(NSURL *_Nullable url, BOOL allowBlank) {
    if (!url) return NO;
    NSString *scheme = url.scheme.lowercaseString ?: @"";
    if (allowBlank && [scheme isEqualToString:@"about"]) {
        return [url.absoluteString.lowercaseString isEqualToString:@"about:blank"];
    }
    if (![scheme isEqualToString:@"https"]) return NO;
    NSString *host = url.host.lowercaseString ?: @"";
    if (!host.length) return NO;
    if ([host isEqualToString:@"apple.com"] || [host hasSuffix:@".apple.com"]) return YES;
    if ([host isEqualToString:@"cdn-apple.com"] || [host hasSuffix:@".cdn-apple.com"]) return YES;
    if ([host isEqualToString:@"aaplimg.com"] || [host hasSuffix:@".aaplimg.com"]) return YES;
    return NO;
}

#pragma mark - VIMD3DMetalDownloadsWatcher

@interface VIMD3DMetalDownloadsWatcher ()
@property(nonatomic, strong, readwrite) NSURL *directoryURL;
@property(nonatomic, assign) _Atomic BOOL watchingAtomic;
@property(nonatomic, assign) _Atomic uint64_t watchGenerationAtomic;
@property(nonatomic, assign) int dirFD;
@property(nonatomic, strong, nullable) dispatch_source_t vnodeSource;
@property(nonatomic, strong, nullable) dispatch_source_t pollTimer;
@property(nonatomic, strong) dispatch_queue_t watchQueue;
@property(nonatomic, strong) NSMutableDictionary<NSString *, NSString *> *baselineMTimeKeyByName;
@property(nonatomic, strong) NSMutableDictionary<NSString *, NSNumber *> *candidateLastSizeByName;
@property(nonatomic, strong) NSMutableDictionary<NSString *, NSString *> *candidateLastMTimeKeyByName;
@property(nonatomic, strong) NSMutableDictionary<NSString *, NSNumber *> *candidateFirstStableNsByName;
@property(nonatomic, strong) NSMutableSet<NSString *> *notifiedKeys;
@end

@implementation VIMD3DMetalDownloadsWatcher

- (BOOL)watching {
    return atomic_load(&_watchingAtomic);
}

+ (NSURL *)defaultDownloadsDirectoryURL {
    NSURL *url = [NSFileManager.defaultManager URLsForDirectory:NSDownloadsDirectory inDomains:NSUserDomainMask].firstObject;
    if (!url) {
        url = [NSURL fileURLWithPath:[NSHomeDirectory() stringByAppendingPathComponent:@"Downloads"] isDirectory:YES];
    }
    return url;
}

+ (BOOL)isCandidateGPTKDMGFileName:(NSString *)fileName {
    if (!fileName.length) return NO;
    if ([fileName hasPrefix:@"."]) return NO;
    NSString *lower = fileName.lowercaseString;
    if ([lower hasSuffix:@".download"] || [lower hasSuffix:@".crdownload"] ||
        [lower hasSuffix:@".part"] || [lower hasSuffix:@".tmp"]) {
        return NO;
    }
    if (![lower hasSuffix:@".dmg"]) return NO;
    BOOL isEvalEnv = ([lower containsString:@"evaluation"] && [lower containsString:@"windows"] && [lower containsString:@"games"]);
    BOOL isGPTK = ([lower containsString:@"game"] && [lower containsString:@"porting"] && [lower containsString:@"toolkit"])
                  || [lower containsString:@"gptk"]
                  || [lower containsString:@"d3dmetal"];
    return isEvalEnv || isGPTK;
}

- (instancetype)initWithDirectoryURL:(NSURL *)directoryURL {
    if ((self = [super init])) {
        _directoryURL = directoryURL ?: [self.class defaultDownloadsDirectoryURL];
        _dirFD = -1;
        _watchQueue = dispatch_queue_create("com.chimeravm.d3dmetal.downloadswatcher", DISPATCH_QUEUE_SERIAL);
        _baselineMTimeKeyByName = [NSMutableDictionary new];
        _candidateLastSizeByName = [NSMutableDictionary new];
        _candidateLastMTimeKeyByName = [NSMutableDictionary new];
        _candidateFirstStableNsByName = [NSMutableDictionary new];
        _notifiedKeys = [NSMutableSet new];
    }
    return self;
}

- (void)dealloc {
    atomic_store(&_watchingAtomic, NO);
    if (_pollTimer) {
        dispatch_source_cancel(_pollTimer);
        _pollTimer = nil;
    }
    if (_vnodeSource) {
        dispatch_source_cancel(_vnodeSource);
        _vnodeSource = nil;
        _dirFD = -1;
    } else if (_dirFD >= 0) {
        close(_dirFD);
        _dirFD = -1;
    }
}

static NSString *VIMFormatMTimeKey(const struct timespec *ts) {
    return [NSString stringWithFormat:@"%lld.%09ld", (long long)ts->tv_sec, ts->tv_nsec];
}

- (NSDictionary<NSString *, NSString *> *)snapshotCandidateMTimesOnWatchQueue {
    NSMutableDictionary<NSString *, NSString *> *snap = [NSMutableDictionary new];
    NSArray<NSString *> *items = [NSFileManager.defaultManager contentsOfDirectoryAtPath:self.directoryURL.path error:nil];
    for (NSString *name in items) {
        if (![self.class isCandidateGPTKDMGFileName:name]) continue;
        NSString *fullPath = [self.directoryURL.path stringByAppendingPathComponent:name];
        struct stat st;
        if (stat(fullPath.fileSystemRepresentation, &st) == 0 && S_ISREG(st.st_mode)) {
            snap[name] = VIMFormatMTimeKey(&st.st_mtimespec);
        }
    }
    return snap;
}

- (BOOL)hasPartialCompanionForFileName:(NSString *)fileName inDirectory:(NSString *)dirPath {
    NSFileManager *fm = NSFileManager.defaultManager;
    for (NSString *suffix in @[@".download", @".crdownload", @".part"]) {
        NSString *companion = [dirPath stringByAppendingPathComponent:[fileName stringByAppendingString:suffix]];
        if ([fm fileExistsAtPath:companion]) return YES;
    }
    return NO;
}

- (void)clearPendingCandidateOnWatchQueue:(NSString *)name {
    [self.candidateLastSizeByName removeObjectForKey:name];
    [self.candidateLastMTimeKeyByName removeObjectForKey:name];
    [self.candidateFirstStableNsByName removeObjectForKey:name];
}

- (void)scanDirectoryOnWatchQueueForGeneration:(uint64_t)generation {
    if (!atomic_load(&_watchingAtomic) || atomic_load(&_watchGenerationAtomic) != generation) return;
    NSString *dirPath = self.directoryURL.path;
    NSArray<NSString *> *items = [NSFileManager.defaultManager contentsOfDirectoryAtPath:dirPath error:nil];
    NSMutableSet<NSString *> *stillPresent = [NSMutableSet new];
    uint64_t nowNs = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);

    for (NSString *name in items) {
        if (![self.class isCandidateGPTKDMGFileName:name]) continue;
        [stillPresent addObject:name];

        if ([self hasPartialCompanionForFileName:name inDirectory:dirPath]) {
            [self clearPendingCandidateOnWatchQueue:name];
            continue;
        }

        NSString *fullPath = [dirPath stringByAppendingPathComponent:name];
        struct stat st;
        if (stat(fullPath.fileSystemRepresentation, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
            [self clearPendingCandidateOnWatchQueue:name];
            continue;
        }

        NSString *mtimeKey = VIMFormatMTimeKey(&st.st_mtimespec);
        NSString *baseline = self.baselineMTimeKeyByName[name];
        if (baseline && [baseline isEqualToString:mtimeKey]) {
            continue;
        }

        NSString *notifyKey = [NSString stringWithFormat:@"%@#%lld#%@", name, (long long)st.st_size, mtimeKey];
        if ([self.notifiedKeys containsObject:notifyKey]) {
            continue;
        }

        NSNumber *prevSize = self.candidateLastSizeByName[name];
        NSString *prevMTime = self.candidateLastMTimeKeyByName[name];
        NSNumber *firstStableNs = self.candidateFirstStableNsByName[name];
        if (!prevSize || prevSize.longLongValue != (long long)st.st_size || !prevMTime || ![prevMTime isEqualToString:mtimeKey] || !firstStableNs) {
            // Reset quiet window whenever size or mtime changes.
            self.candidateLastSizeByName[name] = @((long long)st.st_size);
            self.candidateLastMTimeKeyByName[name] = mtimeKey;
            self.candidateFirstStableNsByName[name] = @(nowNs);
            continue;
        }

        if (nowNs < firstStableNs.unsignedLongLongValue ||
            (nowNs - firstStableNs.unsignedLongLongValue) < kVIMWatcherQuietWindowNs) {
            continue;
        }

        [self clearPendingCandidateOnWatchQueue:name];
        [self.notifiedKeys addObject:notifyKey];
        self.baselineMTimeKeyByName[name] = mtimeKey;

        NSURL *detectedURL = [NSURL fileURLWithPath:fullPath];
        void (^cb)(NSURL *) = self.onCandidateDMGDetected;
        if (cb) {
            dispatch_async(dispatch_get_main_queue(), ^{
                if (atomic_load(&self->_watchingAtomic) && atomic_load(&self->_watchGenerationAtomic) == generation) {
                    cb(detectedURL);
                }
            });
        }
    }

    for (NSString *key in self.candidateLastSizeByName.allKeys.copy) {
        if (![stillPresent containsObject:key]) {
            [self clearPendingCandidateOnWatchQueue:key];
        }
    }
}

- (BOOL)startWatchingWithError:(NSError **)error {
    __block BOOL started = NO;
    __block NSError *openError = nil;
    dispatch_sync(self.watchQueue, ^{
        if (atomic_load(&self->_watchingAtomic)) {
            started = YES;
            return;
        }
        int fd = open(self.directoryURL.path.fileSystemRepresentation, O_EVTONLY | O_CLOEXEC);
        if (fd < 0) {
            openError = [NSError errorWithDomain:NSPOSIXErrorDomain code:errno userInfo:@{
                NSLocalizedDescriptionKey: [NSString stringWithFormat:VIMLocalized(@"d3dmetal.apple.watch-open-failed", @"Could not watch folder “%@”."), self.directoryURL.path]
            }];
            return;
        }

        self.dirFD = fd;
        uint64_t gen = atomic_fetch_add(&self->_watchGenerationAtomic, 1ULL) + 1ULL;
        [self.baselineMTimeKeyByName removeAllObjects];
        [self.baselineMTimeKeyByName addEntriesFromDictionary:[self snapshotCandidateMTimesOnWatchQueue]];
        [self.candidateLastSizeByName removeAllObjects];
        [self.candidateLastMTimeKeyByName removeAllObjects];
        [self.candidateFirstStableNsByName removeAllObjects];
        [self.notifiedKeys removeAllObjects];
        atomic_store(&self->_watchingAtomic, YES);

        __weak typeof(self) weakSelf = self;
        dispatch_source_t vnode = dispatch_source_create(
            DISPATCH_SOURCE_TYPE_VNODE,
            (uintptr_t)fd,
            DISPATCH_VNODE_WRITE | DISPATCH_VNODE_RENAME | DISPATCH_VNODE_EXTEND,
            self.watchQueue);
        dispatch_source_set_event_handler(vnode, ^{
            [weakSelf scanDirectoryOnWatchQueueForGeneration:gen];
        });
        int closeFD = fd;
        dispatch_source_set_cancel_handler(vnode, ^{
            close(closeFD);
        });
        self.vnodeSource = vnode;
        dispatch_resume(vnode);

        dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, self.watchQueue);
        dispatch_source_set_timer(timer,
                                  dispatch_time(DISPATCH_TIME_NOW, (int64_t)(500 * NSEC_PER_MSEC)),
                                  (uint64_t)(500 * NSEC_PER_MSEC),
                                  (uint64_t)(100 * NSEC_PER_MSEC));
        dispatch_source_set_event_handler(timer, ^{
            [weakSelf scanDirectoryOnWatchQueueForGeneration:gen];
        });
        self.pollTimer = timer;
        dispatch_resume(timer);
        started = YES;
    });
    if (!started && error) *error = openError;
    return started;
}

- (void)stopWatching {
    atomic_store(&_watchingAtomic, NO);
    atomic_fetch_add(&_watchGenerationAtomic, 1ULL);
    dispatch_sync(self.watchQueue, ^{
        if (self.pollTimer) {
            dispatch_source_cancel(self.pollTimer);
            self.pollTimer = nil;
        }
        if (self.vnodeSource) {
            dispatch_source_cancel(self.vnodeSource);
            self.vnodeSource = nil;
            self.dirFD = -1;
        } else if (self.dirFD >= 0) {
            close(self.dirFD);
            self.dirFD = -1;
        }
        [self.candidateLastSizeByName removeAllObjects];
        [self.candidateLastMTimeKeyByName removeAllObjects];
        [self.candidateFirstStableNsByName removeAllObjects];
    });
}

@end

#pragma mark - VIMD3DMetalAppleDownloader

static void *kVIMDownloadProgressKVOContext = &kVIMDownloadProgressKVOContext;

@interface VIMD3DMetalAppleDownloader () <NSWindowDelegate, WKNavigationDelegate, WKUIDelegate, WKDownloadDelegate>
@property(nonatomic, weak, nullable) NSWindow *parentHostWindow;
@property(nonatomic, copy, nullable) void (^completionHandler)(VIMD3DMetalValidationResult *_Nullable result, NSError *_Nullable error);
@property(nonatomic, strong) WKWebView *webView;
@property(nonatomic, strong) NSSegmentedControl *queryToggle;
@property(nonatomic, strong) NSButton *backButton;
@property(nonatomic, strong) NSButton *forwardButton;
@property(nonatomic, strong) NSButton *reloadButton;
@property(nonatomic, strong) NSButton *openInBrowserButton;
@property(nonatomic, strong) NSButton *closeSheetButton;
@property(nonatomic, strong) NSTextField *pageHintLabel;
@property(nonatomic, strong) NSView *downloadBar;
@property(nonatomic, strong) NSProgressIndicator *downloadProgressBar;
@property(nonatomic, strong) NSTextField *downloadStatusLabel;
@property(nonatomic, strong) NSButton *cancelDownloadButton;
@property(nonatomic, strong, nullable) WKDownload *activeDownload API_AVAILABLE(macos(11.3));
@property(nonatomic, strong, nullable) NSProgress *observedProgress;
@property(nonatomic, strong, nullable) NSURL *tempDownloadDirectoryURL;
@property(nonatomic, strong, nullable) NSURL *tempDownloadFileURL;
@property(nonatomic, copy, nullable) NSString *activeDownloadFileName;
@property(nonatomic, assign) BOOL importing;
@property(nonatomic, assign) BOOL completed;
@end

@implementation VIMD3DMetalAppleDownloader

+ (NSURL *)evaluationEnvironmentSearchURL {
    return [NSURL URLWithString:kVIMAppleEvalEnvURLString];
}

+ (NSURL *)gamePortingToolkitSearchURL {
    return [NSURL URLWithString:kVIMAppleGPTKURLString];
}

+ (instancetype)presentFromWindow:(nullable NSWindow *)parentWindow
                       completion:(void (^)(VIMD3DMetalValidationResult *_Nullable result, NSError *_Nullable error))completion {
    VIMD3DMetalAppleDownloader *controller = [[self alloc] initWithParentWindow:parentWindow completion:completion];
    if (parentWindow) {
        [parentWindow beginSheet:controller.window completionHandler:nil];
    } else {
        [controller showWindow:nil];
        [controller.window makeKeyAndOrderFront:nil];
    }
    return controller;
}

- (instancetype)initWithParentWindow:(nullable NSWindow *)parentWindow
                          completion:(void (^)(VIMD3DMetalValidationResult *_Nullable result, NSError *_Nullable error))completion {
    NSWindow *window = [[NSWindow alloc] initWithContentRect:NSMakeRect(0, 0, 960, 680)
                                                   styleMask:NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskResizable
                                                     backing:NSBackingStoreBuffered
                                                       defer:NO];
    if ((self = [super initWithWindow:window])) {
        _parentHostWindow = parentWindow;
        _completionHandler = [completion copy];
        window.releasedWhenClosed = NO;
        window.delegate = self;
        window.windowController = self;
        window.minSize = NSMakeSize(720, 520);
        window.title = VIMLocalized(@"d3dmetal.apple.window-title", @"Apple Developer Downloads — Game Porting Toolkit");
        [self buildUI];
        [self loadSearchQueryIndex:0];
        [window center];
    }
    return self;
}

- (void)dealloc {
    [self stopObservingProgress];
    [self cleanupTempDownloadDirectory];
}

- (void)buildUI {
    NSView *content = self.window.contentView;

    // Top control bar
    self.backButton = [NSButton buttonWithImage:[NSImage imageWithSystemSymbolName:@"chevron.left" accessibilityDescription:@"Back"]
                                         target:self
                                         action:@selector(goBack:)];
    self.backButton.bezelStyle = NSBezelStyleTexturedRounded;
    self.backButton.enabled = NO;

    self.forwardButton = [NSButton buttonWithImage:[NSImage imageWithSystemSymbolName:@"chevron.right" accessibilityDescription:@"Forward"]
                                            target:self
                                            action:@selector(goForward:)];
    self.forwardButton.bezelStyle = NSBezelStyleTexturedRounded;
    self.forwardButton.enabled = NO;

    self.reloadButton = [NSButton buttonWithImage:[NSImage imageWithSystemSymbolName:@"arrow.clockwise" accessibilityDescription:@"Reload"]
                                           target:self
                                           action:@selector(reloadPage:)];
    self.reloadButton.bezelStyle = NSBezelStyleTexturedRounded;

    self.queryToggle = [NSSegmentedControl segmentedControlWithLabels:@[
        VIMLocalized(@"d3dmetal.apple.query.eval-env", @"Evaluation Environment"),
        VIMLocalized(@"d3dmetal.apple.query.gptk", @"Game Porting Toolkit"),
    ] trackingMode:NSSegmentSwitchTrackingSelectOne target:self action:@selector(queryToggleChanged:)];
    self.queryToggle.selectedSegment = 0;

    self.openInBrowserButton = [NSButton buttonWithTitle:VIMLocalized(@"d3dmetal.apple.open-in-browser", @"Open in Browser")
                                                  target:self
                                                  action:@selector(openCurrentInBrowser:)];
    self.openInBrowserButton.bezelStyle = NSBezelStyleRounded;

    self.closeSheetButton = [NSButton buttonWithTitle:VIMLocalized(@"common.cancel", @"Cancel")
                                               target:self
                                               action:@selector(closeSheet:)];
    self.closeSheetButton.bezelStyle = NSBezelStyleRounded;

    NSView *spacer = [NSView new];
    [spacer setContentHuggingPriority:1 forOrientation:NSLayoutConstraintOrientationHorizontal];

    NSStackView *toolbar = [NSStackView stackViewWithViews:@[
        self.backButton, self.forwardButton, self.reloadButton,
        self.queryToggle, spacer, self.openInBrowserButton, self.closeSheetButton
    ]];
    toolbar.spacing = 8;
    toolbar.alignment = NSLayoutAttributeCenterY;
    toolbar.translatesAutoresizingMaskIntoConstraints = NO;

    self.pageHintLabel = [NSTextField wrappingLabelWithString:VIMLocalized(@"d3dmetal.apple.hint", @"Sign in with your Apple Account and click Download on “Evaluation environment for Windows games 4.0 beta 4” (or newer). ChimeraVM will stream, validate, and import D3DMetal.framework automatically.")];
    self.pageHintLabel.font = [NSFont systemFontOfSize:11.5];
    self.pageHintLabel.textColor = NSColor.secondaryLabelColor;
    self.pageHintLabel.translatesAutoresizingMaskIntoConstraints = NO;

    WKWebViewConfiguration *config = [WKWebViewConfiguration new];
    config.websiteDataStore = WKWebsiteDataStore.defaultDataStore;
    self.webView = [[WKWebView alloc] initWithFrame:NSZeroRect configuration:config];
    self.webView.navigationDelegate = self;
    self.webView.UIDelegate = self;
    self.webView.translatesAutoresizingMaskIntoConstraints = NO;

    // Bottom download bar
    self.downloadBar = [NSView new];
    self.downloadBar.translatesAutoresizingMaskIntoConstraints = NO;
    self.downloadBar.hidden = YES;

    self.downloadProgressBar = [NSProgressIndicator new];
    self.downloadProgressBar.style = NSProgressIndicatorStyleBar;
    self.downloadProgressBar.indeterminate = NO;
    self.downloadProgressBar.minValue = 0.0;
    self.downloadProgressBar.maxValue = 1.0;
    self.downloadProgressBar.translatesAutoresizingMaskIntoConstraints = NO;

    self.downloadStatusLabel = [NSTextField labelWithString:@""];
    self.downloadStatusLabel.font = [NSFont monospacedDigitSystemFontOfSize:11.5 weight:NSFontWeightRegular];
    self.downloadStatusLabel.textColor = NSColor.labelColor;
    self.downloadStatusLabel.lineBreakMode = NSLineBreakByTruncatingMiddle;
    self.downloadStatusLabel.translatesAutoresizingMaskIntoConstraints = NO;

    self.cancelDownloadButton = [NSButton buttonWithTitle:VIMLocalized(@"d3dmetal.apple.cancel-download", @"Cancel Download")
                                                   target:self
                                                   action:@selector(cancelDownloadAction:)];
    self.cancelDownloadButton.bezelStyle = NSBezelStyleRounded;
    self.cancelDownloadButton.translatesAutoresizingMaskIntoConstraints = NO;

    [self.downloadBar addSubview:self.downloadStatusLabel];
    [self.downloadBar addSubview:self.downloadProgressBar];
    [self.downloadBar addSubview:self.cancelDownloadButton];

    [NSLayoutConstraint activateConstraints:@[
        [self.downloadStatusLabel.leadingAnchor constraintEqualToAnchor:self.downloadBar.leadingAnchor],
        [self.downloadStatusLabel.topAnchor constraintEqualToAnchor:self.downloadBar.topAnchor],
        [self.downloadStatusLabel.trailingAnchor constraintLessThanOrEqualToAnchor:self.cancelDownloadButton.leadingAnchor constant:-10],

        [self.downloadProgressBar.leadingAnchor constraintEqualToAnchor:self.downloadBar.leadingAnchor],
        [self.downloadProgressBar.topAnchor constraintEqualToAnchor:self.downloadStatusLabel.bottomAnchor constant:4],
        [self.downloadProgressBar.trailingAnchor constraintEqualToAnchor:self.cancelDownloadButton.leadingAnchor constant:-10],
        [self.downloadProgressBar.bottomAnchor constraintEqualToAnchor:self.downloadBar.bottomAnchor],

        [self.cancelDownloadButton.trailingAnchor constraintEqualToAnchor:self.downloadBar.trailingAnchor],
        [self.cancelDownloadButton.centerYAnchor constraintEqualToAnchor:self.downloadBar.centerYAnchor],
    ]];

    NSBox *topSep = [NSBox new];
    topSep.boxType = NSBoxSeparator;
    topSep.translatesAutoresizingMaskIntoConstraints = NO;

    for (NSView *v in @[toolbar, self.pageHintLabel, topSep, self.webView, self.downloadBar]) {
        [content addSubview:v];
    }

    [NSLayoutConstraint activateConstraints:@[
        [toolbar.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:14],
        [toolbar.trailingAnchor constraintEqualToAnchor:content.trailingAnchor constant:-14],
        [toolbar.topAnchor constraintEqualToAnchor:content.topAnchor constant:10],

        [self.pageHintLabel.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:14],
        [self.pageHintLabel.trailingAnchor constraintEqualToAnchor:content.trailingAnchor constant:-14],
        [self.pageHintLabel.topAnchor constraintEqualToAnchor:toolbar.bottomAnchor constant:6],

        [topSep.leadingAnchor constraintEqualToAnchor:content.leadingAnchor],
        [topSep.trailingAnchor constraintEqualToAnchor:content.trailingAnchor],
        [topSep.topAnchor constraintEqualToAnchor:self.pageHintLabel.bottomAnchor constant:8],

        [self.webView.leadingAnchor constraintEqualToAnchor:content.leadingAnchor],
        [self.webView.trailingAnchor constraintEqualToAnchor:content.trailingAnchor],
        [self.webView.topAnchor constraintEqualToAnchor:topSep.bottomAnchor],
        [self.webView.bottomAnchor constraintEqualToAnchor:self.downloadBar.topAnchor constant:-8],

        [self.downloadBar.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:14],
        [self.downloadBar.trailingAnchor constraintEqualToAnchor:content.trailingAnchor constant:-14],
        [self.downloadBar.bottomAnchor constraintEqualToAnchor:content.bottomAnchor constant:-10],
    ]];
}

- (void)loadSearchQueryIndex:(NSInteger)index {
    NSURL *url = (index == 1) ? [self.class gamePortingToolkitSearchURL] : [self.class evaluationEnvironmentSearchURL];
    [self.webView loadRequest:[NSURLRequest requestWithURL:url]];
}

- (void)queryToggleChanged:(NSSegmentedControl *)sender {
    [self loadSearchQueryIndex:sender.selectedSegment];
}

- (void)goBack:(id)sender { (void)sender; [self.webView goBack]; }
- (void)goForward:(id)sender { (void)sender; [self.webView goForward]; }
- (void)reloadPage:(id)sender { (void)sender; [self.webView reload]; }

- (void)openCurrentInBrowser:(id)sender {
    (void)sender;
    NSURL *url = self.webView.URL ?: [self.class evaluationEnvironmentSearchURL];
    if (url) [NSWorkspace.sharedWorkspace openURL:url];
}

- (void)cancelDownloadAction:(id)sender {
    (void)sender;
    [self cancelActiveDownload];
}

- (void)cancelActiveDownload {
    if (@available(macOS 11.3, *)) {
        if (self.activeDownload) {
            WKDownload *dl = self.activeDownload;
            self.activeDownload = nil;
            [self stopObservingProgress];
            [dl cancel:^(NSData *resumeData) {
                (void)resumeData;
            }];
            [self cleanupTempDownloadDirectory];
            self.downloadBar.hidden = YES;
            self.downloadStatusLabel.stringValue = VIMLocalized(@"d3dmetal.apple.download-cancelled", @"Download cancelled.");
        }
    }
}

- (void)closeSheet:(id)sender {
    (void)sender;
    if (self.importing) return;
    [self cancelActiveDownload];
    [self finishWithResult:nil error:nil dismissWindow:YES];
}

- (BOOL)windowShouldClose:(NSWindow *)sender {
    (void)sender;
    return !self.importing;
}

- (void)windowWillClose:(NSNotification *)notification {
    (void)notification;
    [self cancelActiveDownload];
    if (!self.completed) {
        [self finishWithResult:nil error:nil dismissWindow:NO];
    }
}

- (void)finishWithResult:(nullable VIMD3DMetalValidationResult *)result
                   error:(nullable NSError *)error
           dismissWindow:(BOOL)dismiss {
    if (self.completed) return;
    self.completed = YES;
    [self stopObservingProgress];
    [self cleanupTempDownloadDirectory];

    void (^cb)(VIMD3DMetalValidationResult *_Nullable, NSError *_Nullable) = self.completionHandler;
    self.completionHandler = nil;

    if (dismiss) {
        if (self.parentHostWindow && self.window.sheetParent == self.parentHostWindow) {
            [self.parentHostWindow endSheet:self.window];
            [self.window orderOut:nil];
        } else {
            [self.window close];
        }
    }
    if (cb) {
        cb(result, error);
    }
}

- (void)cleanupTempDownloadDirectory {
    if (self.importing) return;
    if (self.tempDownloadDirectoryURL) {
        [NSFileManager.defaultManager removeItemAtURL:self.tempDownloadDirectoryURL error:nil];
        self.tempDownloadDirectoryURL = nil;
        self.tempDownloadFileURL = nil;
    }
}

#pragma mark - Progress Observation

- (void)startObservingProgress:(NSProgress *)progress {
    [self stopObservingProgress];
    if (!progress) return;
    self.observedProgress = progress;
    [progress addObserver:self forKeyPath:@"fractionCompleted" options:NSKeyValueObservingOptionNew context:kVIMDownloadProgressKVOContext];
    [progress addObserver:self forKeyPath:@"completedUnitCount" options:NSKeyValueObservingOptionNew context:kVIMDownloadProgressKVOContext];
    [progress addObserver:self forKeyPath:@"totalUnitCount" options:NSKeyValueObservingOptionNew context:kVIMDownloadProgressKVOContext];
    [self updateDownloadProgressUI];
}

- (void)stopObservingProgress {
    if (!self.observedProgress) return;
    @try {
        [self.observedProgress removeObserver:self forKeyPath:@"fractionCompleted" context:kVIMDownloadProgressKVOContext];
        [self.observedProgress removeObserver:self forKeyPath:@"completedUnitCount" context:kVIMDownloadProgressKVOContext];
        [self.observedProgress removeObserver:self forKeyPath:@"totalUnitCount" context:kVIMDownloadProgressKVOContext];
    } @catch (NSException *exception) {
        (void)exception;
    }
    self.observedProgress = nil;
}

- (void)observeValueForKeyPath:(NSString *)keyPath
                      ofObject:(id)object
                        change:(NSDictionary<NSKeyValueChangeKey, id> *)change
                       context:(void *)context {
    if (context == kVIMDownloadProgressKVOContext) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [self updateDownloadProgressUI];
        });
        return;
    }
    [super observeValueForKeyPath:keyPath ofObject:object change:change context:context];
}

- (void)updateDownloadProgressUI {
    if (!self.observedProgress || self.importing) return;
    int64_t completed = self.observedProgress.completedUnitCount;
    int64_t total = self.observedProgress.totalUnitCount;
    NSString *fileName = self.activeDownloadFileName ?: @"D3DMetal.dmg";
    NSString *doneStr = [NSByteCountFormatter stringFromByteCount:MAX(0LL, completed) countStyle:NSByteCountFormatterCountStyleFile];
    if (total > 0) {
        double frac = MIN(1.0, MAX(0.0, (double)completed / (double)total));
        self.downloadProgressBar.indeterminate = NO;
        self.downloadProgressBar.doubleValue = frac;
        NSString *totalStr = [NSByteCountFormatter stringFromByteCount:total countStyle:NSByteCountFormatterCountStyleFile];
        self.downloadStatusLabel.stringValue = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.apple.downloading-progress", @"Downloading %@ — %@ / %@ (%.0f%%)"),
                                                fileName, doneStr, totalStr, frac * 100.0];
    } else {
        self.downloadProgressBar.indeterminate = YES;
        [self.downloadProgressBar startAnimation:nil];
        self.downloadStatusLabel.stringValue = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.apple.downloading-indeterminate", @"Downloading %@ — %@"),
                                                fileName, doneStr];
    }
}

#pragma mark - WKNavigationDelegate & WKUIDelegate

- (void)updateNavButtons {
    self.backButton.enabled = self.webView.canGoBack;
    self.forwardButton.enabled = self.webView.canGoForward;
}

- (void)webView:(WKWebView *)webView didFinishNavigation:(WKNavigation *)navigation {
    (void)webView; (void)navigation;
    [self updateNavButtons];
}

- (void)webView:(WKWebView *)webView didCommitNavigation:(WKNavigation *)navigation {
    (void)webView; (void)navigation;
    [self updateNavButtons];
}

- (WKWebView *)webView:(WKWebView *)webView
createWebViewWithConfiguration:(WKWebViewConfiguration *)configuration
   forNavigationAction:(WKNavigationAction *)navigationAction
        windowFeatures:(WKWindowFeatures *)windowFeatures {
    (void)configuration; (void)windowFeatures;
    NSURL *targetURL = navigationAction.request.URL;
    if (!navigationAction.targetFrame.isMainFrame && VIMIsAllowedAppleURL(targetURL, NO)) {
        [webView loadRequest:navigationAction.request];
    }
    return nil;
}

- (void)webView:(WKWebView *)webView
decidePolicyForNavigationAction:(WKNavigationAction *)navigationAction
decisionHandler:(void (^)(WKNavigationActionPolicy))decisionHandler {
    (void)webView;
    NSURL *url = navigationAction.request.URL;
    BOOL allowBlank = !navigationAction.targetFrame.isMainFrame;
    if (!VIMIsAllowedAppleURL(url, allowBlank)) {
        if (navigationAction.targetFrame.isMainFrame && url.host.length) {
            self.pageHintLabel.stringValue = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.apple.blocked-host", @"Blocked navigation to non-Apple host “%@”."), url.host];
        }
        decisionHandler(WKNavigationActionPolicyCancel);
        return;
    }
    if (@available(macOS 11.3, *)) {
        if (navigationAction.shouldPerformDownload) {
            if (self.importing) {
                decisionHandler(WKNavigationActionPolicyCancel);
                return;
            }
            decisionHandler(WKNavigationActionPolicyDownload);
            return;
        }
    }
    decisionHandler(WKNavigationActionPolicyAllow);
}

- (void)webView:(WKWebView *)webView
decidePolicyForNavigationResponse:(WKNavigationResponse *)navigationResponse
decisionHandler:(void (^)(WKNavigationResponsePolicy))decisionHandler {
    (void)webView;
    NSURLResponse *resp = navigationResponse.response;
    if (!VIMIsAllowedAppleURL(resp.URL, !navigationResponse.forMainFrame)) {
        decisionHandler(WKNavigationResponsePolicyCancel);
        return;
    }
    NSString *ext = resp.URL.pathExtension.lowercaseString ?: @"";
    NSString *suggested = resp.suggestedFilename.lowercaseString ?: @"";
    NSString *host = resp.URL.host.lowercaseString ?: @"";
    NSString *mime = resp.MIMEType.lowercaseString ?: @"";

    BOOL isDMG = [ext isEqualToString:@"dmg"] || [suggested hasSuffix:@".dmg"];
    BOOL isAppleDownloadHost = ([host isEqualToString:@"download.developer.apple.com"] || [host hasSuffix:@".download.developer.apple.com"])
                               && ![mime hasPrefix:@"text/html"];
    BOOL shouldDownload = isDMG || isAppleDownloadHost || !navigationResponse.canShowMIMEType;

    if (shouldDownload) {
        if (self.importing) {
            decisionHandler(WKNavigationResponsePolicyCancel);
            return;
        }
        if (@available(macOS 11.3, *)) {
            decisionHandler(WKNavigationResponsePolicyDownload);
            return;
        } else {
            if (resp.URL && VIMIsAllowedAppleURL(resp.URL, NO)) {
                [NSWorkspace.sharedWorkspace openURL:resp.URL];
            }
            decisionHandler(WKNavigationResponsePolicyCancel);
            return;
        }
    }
    decisionHandler(WKNavigationResponsePolicyAllow);
}

- (void)attachDownload:(WKDownload *)download API_AVAILABLE(macos(11.3)) {
    if (self.importing || self.completed) {
        [download cancel:^(NSData *resumeData) { (void)resumeData; }];
        return;
    }
    [self cancelActiveDownload];
    self.activeDownload = download;
    download.delegate = self;
    self.downloadBar.hidden = NO;
    self.cancelDownloadButton.enabled = YES;
    self.downloadProgressBar.indeterminate = YES;
    [self.downloadProgressBar startAnimation:nil];
    self.downloadStatusLabel.stringValue = VIMLocalized(@"d3dmetal.apple.starting-download", @"Starting download from Apple Developer…");
    [self startObservingProgress:download.progress];
}

- (void)webView:(WKWebView *)webView navigationAction:(WKNavigationAction *)navigationAction didBecomeDownload:(WKDownload *)download API_AVAILABLE(macos(11.3)) {
    (void)webView; (void)navigationAction;
    [self attachDownload:download];
}

- (void)webView:(WKWebView *)webView navigationResponse:(WKNavigationResponse *)navigationResponse didBecomeDownload:(WKDownload *)download API_AVAILABLE(macos(11.3)) {
    (void)webView; (void)navigationResponse;
    [self attachDownload:download];
}

#pragma mark - WKDownloadDelegate

- (void)download:(WKDownload *)download
willPerformHTTPRedirection:(NSHTTPURLResponse *)response
      newRequest:(NSURLRequest *)request
 decisionHandler:(void (^)(WKDownloadRedirectPolicy))decisionHandler API_AVAILABLE(macos(11.3)) {
    (void)response;
    if (download != self.activeDownload || !VIMIsAllowedAppleURL(request.URL, NO)) {
        decisionHandler(WKDownloadRedirectPolicyCancel);
        return;
    }
    decisionHandler(WKDownloadRedirectPolicyAllow);
}

- (void)download:(WKDownload *)download
decideDestinationUsingResponse:(NSURLResponse *)response
suggestedFilename:(NSString *)suggestedFilename
completionHandler:(void (^)(NSURL *_Nullable destination))completionHandler API_AVAILABLE(macos(11.3)) {
    if (download != self.activeDownload || self.importing || self.completed || !VIMIsAllowedAppleURL(response.URL, NO)) {
        completionHandler(nil);
        return;
    }
    [self cleanupTempDownloadDirectory];

    NSString *dirName = [NSString stringWithFormat:@"chimera-gptk-dl-%@", NSUUID.UUID.UUIDString];
    NSURL *tmpDir = [NSURL fileURLWithPath:[NSTemporaryDirectory() stringByAppendingPathComponent:dirName] isDirectory:YES];
    NSError *mkErr = nil;
    if (![NSFileManager.defaultManager createDirectoryAtURL:tmpDir withIntermediateDirectories:YES attributes:nil error:&mkErr]) {
        completionHandler(nil);
        return;
    }

    NSString *baseName = suggestedFilename.lastPathComponent;
    if (!baseName.length || [baseName isEqualToString:@"/"] || [baseName isEqualToString:@".."] || [baseName isEqualToString:@"."]) {
        baseName = @"Evaluation_environment_for_Windows_games.dmg";
    }
    NSURL *destURL = [tmpDir URLByAppendingPathComponent:baseName];
    self.tempDownloadDirectoryURL = tmpDir;
    self.tempDownloadFileURL = destURL;
    self.activeDownloadFileName = baseName;
    [self updateDownloadProgressUI];
    completionHandler(destURL);
}

- (void)downloadDidFinish:(WKDownload *)download API_AVAILABLE(macos(11.3)) {
    if (download != self.activeDownload) return;
    self.activeDownload = nil;
    [self stopObservingProgress];

    NSURL *dmgURL = self.tempDownloadFileURL;
    NSURL *ownedTempDir = self.tempDownloadDirectoryURL;
    self.tempDownloadDirectoryURL = nil;
    self.tempDownloadFileURL = nil;
    if (!dmgURL) {
        if (ownedTempDir) [NSFileManager.defaultManager removeItemAtURL:ownedTempDir error:nil];
        self.downloadBar.hidden = YES;
        return;
    }

    self.importing = YES;
    self.cancelDownloadButton.enabled = NO;
    self.closeSheetButton.enabled = NO;
    self.downloadProgressBar.indeterminate = YES;
    [self.downloadProgressBar startAnimation:nil];
    self.downloadStatusLabel.stringValue = VIMLocalized(@"d3dmetal.apple.validating-importing", @"Validating and importing D3DMetal.framework (5/5 ARM64, 4.0 beta 4+)…");

    __weak typeof(self) weakSelf = self;
    [VIMD3DMetalManager importFromDMGAtURL:dmgURL completion:^(VIMD3DMetalValidationResult *result, NSError *error) {
        if (ownedTempDir) {
            [NSFileManager.defaultManager removeItemAtURL:ownedTempDir error:nil];
        }
        __strong typeof(weakSelf) strongSelf = weakSelf;
        if (!strongSelf) return;
        strongSelf.importing = NO;
        strongSelf.closeSheetButton.enabled = YES;
        if (strongSelf.completed) return;
        if (result.valid && !error) {
            [strongSelf finishWithResult:result error:nil dismissWindow:YES];
        } else {
            [strongSelf.downloadProgressBar stopAnimation:nil];
            strongSelf.downloadBar.hidden = YES;
            NSError *reportErr = error ?: [NSError errorWithDomain:VIMD3DMetalErrorDomain code:30 userInfo:@{
                NSLocalizedDescriptionKey: result.failureReason ?: VIMLocalized(@"d3dmetal.error.dmg-import-failed", @"Failed to import D3DMetal.framework from the disk image.")
            }];
            NSAlert *alert = [NSAlert new];
            alert.alertStyle = NSAlertStyleWarning;
            alert.messageText = VIMLocalized(@"d3dmetal.setup.alert.import-failed-title", @"Could Not Import D3DMetal.framework");
            alert.informativeText = reportErr.localizedDescription;
            [alert addButtonWithTitle:VIMLocalized(@"common.ok", @"OK")];
            [alert beginSheetModalForWindow:strongSelf.window completionHandler:nil];
        }
    }];
}

- (void)download:(WKDownload *)download didFailWithError:(NSError *)error resumeData:(nullable NSData *)resumeData API_AVAILABLE(macos(11.3)) {
    (void)resumeData;
    if (download != self.activeDownload) return;
    self.activeDownload = nil;
    [self stopObservingProgress];
    [self cleanupTempDownloadDirectory];
    [self.downloadProgressBar stopAnimation:nil];
    self.downloadBar.hidden = YES;

    if ([error.domain isEqualToString:NSURLErrorDomain] && error.code == NSURLErrorCancelled) {
        return;
    }
    NSAlert *alert = [NSAlert new];
    alert.alertStyle = NSAlertStyleWarning;
    alert.messageText = VIMLocalized(@"d3dmetal.apple.download-failed-title", @"Download Failed");
    alert.informativeText = error.localizedDescription ?: VIMLocalized(@"d3dmetal.apple.download-failed-detail", @"Could not finish downloading the disk image from Apple Developer.");
    [alert addButtonWithTitle:VIMLocalized(@"common.ok", @"OK")];
    [alert beginSheetModalForWindow:self.window completionHandler:nil];
}

@end
