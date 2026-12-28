#import <Cocoa/Cocoa.h>
#import <QuartzCore/QuartzCore.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <sys/socket.h>
#import <sys/un.h>
#import <unistd.h>
#import "VIMMetalView.h"
#import "VIMDisplayConnection.h"
#import "VIMSession.h"
#import "VIMMachine.h"
#import "../probes/windows-sharing-fixture.h"
#import "VIMMenuController.h"
#import "VIMLibraryViewController.h"
#import "VIMPerformanceMonitorController.h"
#import "VIMVMwareToolsController.h"
#import "VIMCPUBackend.h"
#import "VIMGuestFamilies.h"
#include "../Shared/vim-vmport-wire.h"
#include "../vendor/qemu/hw/display/apple-gfx-app-wire.h"

static int gFailures = 0;

static void Expect(BOOL cond, int line, NSString *msg) {
    if (!cond) {
        fprintf(stderr, "FAIL (line %d): %s\n", line, msg.UTF8String);
        gFailures++;
    }
}
#define CHECK(cond, fmt, ...) Expect((cond), __LINE__, [NSString stringWithFormat:@fmt, ##__VA_ARGS__])

@interface VIMTDDWheelEvent : NSEvent
@property CGFloat x, y, pointsX, pointsY;
@property BOOL precise, inverted;
@property NSEventPhase gesturePhase, gestureMomentumPhase;
@end

@implementation VIMTDDWheelEvent
- (CGFloat)deltaX { return self.x; }
- (CGFloat)deltaY { return self.y; }
- (CGFloat)scrollingDeltaX { return self.pointsX; }
- (CGFloat)scrollingDeltaY { return self.pointsY; }
- (BOOL)hasPreciseScrollingDeltas { return self.precise; }
- (BOOL)isDirectionInvertedFromDevice { return self.inverted; }
- (NSEventPhase)phase { return self.gesturePhase; }
- (NSEventPhase)momentumPhase { return self.gestureMomentumPhase; }
@end

@interface VIMTDDMockMachine : NSObject
@property(copy) NSString *guest;
@property BOOL windowsGuest;
@property(getter=isWindowsExpressInstalling) BOOL windowsExpressInstalling;
@property BOOL preMetalGuest;
@property(copy) NSString *name;
@property(strong) NSURL *URL;
@property(copy) NSDictionary *configuration;
@property(copy) NSDictionary *editableConfiguration;
@property BOOL requiresInstallerDisplay;
@property CGFloat guestDisplayMaxWidth;
@property uint64_t diskCapacityBytes;
@property BOOL hasPendingHostAssemblyVerification;
@property BOOL hasPendingGuestUpdate;
@end
@implementation VIMTDDMockMachine
- (instancetype)init {
    if ((self = [super init])) {
        _name = @"TDD VM";
        _URL = [NSURL fileURLWithPath:@"/tmp/vim-tdd-nonexistent.vintelmac"];
        _configuration = @{@"Identifier": @"tdd-vm-default", @"CPUCount": @4, @"MemoryMiB": @4096};
        _editableConfiguration = _configuration;
    }
    return self;
}
@end

@interface VIMTDDMockScreen : NSScreen
@property NSInteger mockFPS;
@end
@implementation VIMTDDMockScreen
- (NSInteger)maximumFramesPerSecond { return self.mockFPS; }
- (NSTimeInterval)minimumRefreshInterval { return self.mockFPS > 0 ? (1.0 / (double)self.mockFPS) : 0.0; }
- (NSDictionary<NSDeviceDescriptionKey, id> *)deviceDescription { return @{}; }
@end

@interface VIMTDDRefreshWindow : NSWindow
@property(strong) NSScreen *mockScreen;
@property BOOL mockKey;
@end
@implementation VIMTDDRefreshWindow
- (NSScreen *)screen { return self.mockScreen ?: [super screen]; }
- (BOOL)isKeyWindow { return self.mockKey; }
@end

@interface VIMTDDMouseEvent : NSEvent
@property NSEventType mockType;
@property NSPoint mockLocation;
@property CGFloat mockDeltaX, mockDeltaY;
@property(weak) NSWindow *mockWindow;
@end
@implementation VIMTDDMouseEvent
- (NSEventType)type { return self.mockType; }
- (NSPoint)locationInWindow { return self.mockLocation; }
- (CGFloat)deltaX { return self.mockDeltaX; }
- (CGFloat)deltaY { return self.mockDeltaY; }
- (NSWindow *)window { return self.mockWindow; }
@end

@interface VIMTDDMockLibrary : VIMLibraryViewController
@property(strong) VIMMachine *mockSelected;
@end
@implementation VIMTDDMockLibrary
- (VIMMachine *)selected { return self.mockSelected; }
- (VIMMachine *)selectedMachine { return self.mockSelected; }
@end

@interface VIMTDDMockTask : NSObject
@property(getter=isRunning) BOOL running;
@property int processIdentifier;
@end
@implementation VIMTDDMockTask
@end

typedef void (^VIMTDDReply)(NSError *error);

@interface VIMTDDMockControl : NSObject
@property(copy) NSString *holdCommand;
@property(copy) VIMTDDReply heldReply;
- (void)replyWithError:(NSError *)error;
- (void)trace:(NSString *)label;
@property(strong) NSMutableArray<NSDictionary *> *commands;
@property(strong) NSArray *mockMice;
@property(copy) NSString *mockStatus;
@end
@implementation VIMTDDMockControl
- (instancetype)init {
    if ((self = [super init])) {
        _commands = [NSMutableArray array];
        _mockStatus = @"running";
    }
    return self;
}
- (void)execute:(NSString *)command arguments:(NSDictionary *)arguments completion:(void (^)(id, NSError *))completion {
    [self.commands addObject:@{@"command": command ?: @"", @"arguments": arguments ?: @{}}];
    __weak VIMTDDMockControl *weakSelf = self;
    NSString *statusAtRequest = self.mockStatus;
    VIMTDDReply reply = ^(NSError *error) {
        id result = @{};
        if (!error) {
            if ([command isEqual:@"stop"]) weakSelf.mockStatus = @"paused";
            if ([command isEqual:@"cont"]) weakSelf.mockStatus = @"running";
            if ([command isEqual:@"query-status"]) result = @{@"status": statusAtRequest};
            if ([command isEqual:@"query-mice"] && weakSelf.mockMice) result = weakSelf.mockMice;
        }
        if (completion) completion(result, error);
    };
    if ([command isEqual:self.holdCommand]) {
        self.holdCommand = nil;
        self.heldReply = reply;
    } else reply(nil);
}
- (void)replyWithError:(NSError *)error {
    VIMTDDReply reply = self.heldReply;
    self.heldReply = nil;
    CHECK(reply != nil, "Expected a delayed QMP reply");
    if (reply) reply(error);
}
- (void)trace:(NSString *)label {
    NSData *json = [NSJSONSerialization dataWithJSONObject:self.commands options:NSJSONWritingSortedKeys error:nil];
    fprintf(stderr, "T15 %s %s\n", label.UTF8String, [[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding].UTF8String);
}
- (void)close {}
@end

@interface VIMTDDTrackingView : VIMMetalView
@property BOOL trackedPosCalled;
@property NSPoint lastTrackedPos;
@end
@implementation VIMTDDTrackingView
- (void)setGuestCursorTrackedPosition:(NSPoint)pos {
    self.trackedPosCalled = YES;
    self.lastTrackedPos = pos;
    SEL superSel = NSSelectorFromString(@"setGuestCursorTrackedPosition:");
    if ([VIMMetalView instancesRespondToSelector:superSel]) {
        struct objc_super sup = { self, VIMMetalView.class };
        ((void (*)(struct objc_super *, SEL, NSPoint))objc_msgSendSuper)(&sup, superSel, pos);
    }
}
@end

@interface VIMTDDKeyWindow : NSWindow
@end
@implementation VIMTDDKeyWindow
- (BOOL)isKeyWindow { return YES; }
@end

@interface VIMTDDActiveMetalView : VIMMetalView
@property NSUInteger decoupleCount;
@end
@implementation VIMTDDActiveMetalView
- (BOOL)canCaptureInput { return self.inputHandler != nil && self.window.isKeyWindow; }
- (void)captureInput {
    if (self.window && (![self canCaptureInput] || self.window.firstResponder != self)) return;
    [self setValue:@YES forKey:@"inputCaptured"];
}
- (void)applyRelativeMouseWarpAndAssociation:(BOOL)relative {
    if (relative) self.decoupleCount++;
}
@end

@interface VIMMetalView (TDDPrivate)
- (void)sendKey:(id)key down:(BOOL)down;
- (void)noteGuestInputPulseForced:(BOOL)forced;
- (void)handleVsyncDisplayLinkTickFromCADisplayLink:(BOOL)fromCA;
@end

// Drive foreground changes and display ticks without taking keyboard focus.
@interface VIMTDDVsyncView : VIMMetalView
@property BOOL visible, focused;
@end
@implementation VIMTDDVsyncView
- (BOOL)isWindowVisiblyPresented { return self.visible; }
- (BOOL)isWindowFocused { return self.focused; }
- (uint32_t)currentHostRefreshHz { return 75; }
- (void)ensureDisplayLinkCreated {}
- (void)ensureLegacyDisplayLinkForDisplay:(CGDirectDisplayID)screenID {}
@end

static void CheckFocusedVsync(void) {
    VIMTDDVsyncView *view = [[VIMTDDVsyncView alloc] initWithFrame:NSMakeRect(0, 0, 64, 64)];
    view.visible = view.focused = YES;
    [view updateWindowVisibility];
    __block NSUInteger reports = 0, pulses = 0, ticks = 0;
    view.windowVisibilityChanged = ^(BOOL visible, BOOL focused, uint32_t hz, BOOL pulse) {
        reports++;
        if (pulse) pulses++;
    };
    view.vsyncTickHandler = ^(uint64_t timestamp, uint32_t hz) {
        CHECK(hz == 75, "Unexpected VSync rate %u", hz);
        ticks++;
    };
    [view updateWindowVisibility];
    CHECK(reports == 1, "Deliver initial visibility even if the view was attached before its handler");
    [view setVsyncArmed:YES targetHz:75];
    CHECK([[view frameDiagnostics][@"VsyncRunning"] boolValue], "Armed foreground must run without recent frames");
    [view handleVsyncDisplayLinkTickFromCADisplayLink:YES];
    [view noteGuestInputPulse];
    [view noteGuestInputPulse];
    CHECK(pulses == 1 && ticks == 1, "Coalesce continuous motion, forward every armed tick");
    [view noteGuestInputPulseForced:YES];
    CHECK(pulses == 2, "A button press must bypass motion throttling");

    for (int i = 0; i < 2; i++) {
        view.focused = i == 1;
        view.visible = i == 0;
        [view updateWindowVisibility];
        CHECK(![[view frameDiagnostics][@"VsyncRunning"] boolValue], "Pause on focus loss or occlusion");
        [view handleVsyncDisplayLinkTickFromCADisplayLink:YES];
        CHECK(ticks == 1 + i, "A late callback must not send a background tick");
        view.visible = view.focused = YES;
        [view updateWindowVisibility];
        [view noteGuestInputPulse];
        [view handleVsyncDisplayLinkTickFromCADisplayLink:YES];
        CHECK(pulses == 3 + i && ticks == 2 + i, "Forward the first pulse and tick immediately on return");
    }
    [view setValue:@(CACurrentMediaTime()) forKey:@"lastFrameSubmittedAt"];
    view.focused = NO;
    [view setVsyncArmed:NO targetHz:0];
    CHECK(![[view frameDiagnostics][@"VsyncRunning"] boolValue], "Recent frames must not restart a background link");
    [view updateWindowVisibility];
    [view setValue:@(CACurrentMediaTime()) forKey:@"lastInputPulseAt"];
    view.focused = YES;
    [view noteGuestInputPulse];
    CHECK(pulses == 5, "A focus-return event can precede the window notification");
    [view setValue:@(CACurrentMediaTime() - 0.040) forKey:@"lastInputPulseAt"];
    [view noteGuestInputPulse];
    CHECK(pulses == 6, "Motion after a short pause must not wait for the old 80 ms interval");
}

@interface VIMSession (TDDPrivate)
- (void)installInputHandler;
- (NSError *)cleanUp;
- (void)undo:(nullable id)sender;
- (void)cut:(nullable id)sender;
- (void)copy:(nullable id)sender;
- (void)paste:(nullable id)sender;
- (void)selectAll:(nullable id)sender;
- (void)sendForceQuitKey:(nullable id)sender;
- (void)installWindowControls:(BOOL)running;
- (void)refreshRunState;
- (NSDictionary<NSString *, id> *)performanceMonitorSnapshot;
@end

@interface VIMMenuController (TDDPrivate)
- (void)buildGuestMenus:(nullable VIMSession *)session;
@property(readonly) NSMenuItem *actionsItem;
@end

@interface VIMLibraryViewController (TDDPrivate)
- (void)menuNeedsUpdate:(NSMenu *)menu;
- (BOOL)validateMenuItem:(NSMenuItem *)item;
@end

@interface VIMPerformanceMonitorController (TDDPrivate)
- (void)sampleNow;
@end

static BOOL WriteFullBytes(int fd, const void *buf, size_t len) {
    const uint8_t *p = buf;
    while (len > 0) {
        ssize_t n = write(fd, p, len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return NO;
        p += (size_t)n;
        len -= (size_t)n;
    }
    return YES;
}

static BOOL ReadFullBytes(int fd, void *buf, size_t len) {
    uint8_t *p = buf;
    while (len > 0) {
        ssize_t n = read(fd, p, len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return NO;
        p += (size_t)n;
        len -= (size_t)n;
    }
    return YES;
}

static int ConnectLocalUnixSocket(NSString *path) {
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    strlcpy(addr.sun_path, path.fileSystemRepresentation, sizeof(addr.sun_path));
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct timeval tv = { .tv_sec = 3, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static BOOL ReadNextStateSync(int fd, VimVmportHostState *outState) {
    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:2.0];
    while ([deadline timeIntervalSinceNow] > 0) {
        VimVmportMsgHeader hdr = {0};
        if (!ReadFullBytes(fd, &hdr, sizeof(hdr))) return NO;
        if (hdr.magic != VIM_VMPORT_MAGIC || hdr.payload_len > VIM_VMPORT_MAX_PAYLOAD) return NO;
        NSMutableData *payload = [NSMutableData dataWithLength:hdr.payload_len];
        if (hdr.payload_len > 0 && !ReadFullBytes(fd, payload.mutableBytes, hdr.payload_len)) return NO;
        if (hdr.op == VIM_VMPORT_STATE_SYNC && hdr.payload_len == sizeof(VimVmportHostState)) {
            if (outState) memcpy(outState, payload.bytes, sizeof(VimVmportHostState));
            return YES;
        }
    }
    return NO;
}

static NSDictionary *KeyEvent(NSString *key, BOOL down) {
    return @{@"type": @"key", @"data": @{@"key": @{@"type": @"qcode", @"data": key}, @"down": @(down)}};
}

static NSDictionary *LeftButton(BOOL down) {
    return @{@"type": @"btn", @"data": @{@"button": @"left", @"down": @(down)}};
}

static void CheckFreshKey(VIMMetalView *view, VIMTDDMockControl *control) {
    [control.commands removeAllObjects];
    [view sendKey:@"s" down:YES];
    [view sendKey:@"s" down:NO];
    CHECK(control.commands.count == 2 &&
          [control.commands[0][@"arguments"][@"events"] isEqual:@[KeyEvent(@"s", YES)]] &&
          [control.commands[1][@"arguments"][@"events"] isEqual:@[KeyEvent(@"s", NO)]],
          "Fresh key must reach QMP exactly once in each direction");
    [control trace:@"fresh-key"];
}

static void CheckBlockedInput(VIMSession *session, VIMMetalView *view, VIMTDDMockControl *control) {
    NSUInteger count = control.commands.count;
    [view sendKey:@"s" down:YES];
    view.inputHandler(@[LeftButton(YES)]);
    [session copy:nil];
    CHECK(control.commands.count == count, "No guest input while paused or transitioning");
}

static NSArray<NSString *> *LastSentQCodes(VIMTDDMockControl *control) {
    NSDictionary *last = control.commands.lastObject;
    if (![last[@"command"] isEqual:@"send-key"]) return nil;
    NSMutableArray<NSString *> *out = [NSMutableArray array];
    for (NSDictionary *entry in last[@"arguments"][@"keys"]) {
        if ([entry[@"type"] isEqual:@"qcode"] && [entry[@"data"] isKindOfClass:NSString.class]) {
            [out addObject:entry[@"data"]];
        }
    }
    return out;
}

static BOOL SendHelloWithFD(int sock, int memfd) {
    AppleGFXAppMessage hello = { .magic = APPLE_GFX_APP_MAGIC, .operation = APPLE_GFX_APP_HELLO };
    struct iovec iov = { &hello, sizeof(hello) };
    char ctrl[CMSG_SPACE(sizeof(int))] = {0};
    struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = ctrl, .msg_controllen = sizeof(ctrl) };
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &memfd, sizeof(int));
    return sendmsg(sock, &msg, 0) == (ssize_t)sizeof(hello);
}

// Exercise the existing Settings window without displaying it or opening a VM.
@interface VIMConfigurationWindow : NSWindowController
- (instancetype)initWithMachine:(VIMMachine *)machine;
- (void)selectSection:(NSToolbarItem *)sender;
- (void)sessionStateChanged:(NSNotification *)notification;
@property(readonly) VIMMachine *machine;
@property(readonly) NSTextField *feedback;
@property(readonly) NSTextView *descriptionEditor;
@property(readonly) NSDictionary *fields;
@end

static void CheckPreferenceNotifications(void) {
    WindowsSharingFixture *fixture = [[WindowsSharingFixture alloc] initWithMachineClass:VIMMachine.class
                                                                              legacyOnly:YES locked:YES];
    WindowsSharingFixture *other = [[WindowsSharingFixture alloc] initWithMachineClass:VIMMachine.class
                                                                            legacyOnly:NO locked:NO];
    NSNotificationCenter *center = NSNotificationCenter.defaultCenter;
    __block unsigned edits = 0, scans = 0;
    id library = [center addObserverForName:@"VIMLibraryChanged" object:nil queue:nil
                                usingBlock:^(NSNotification *note) { scans++; }];
    id settings = [center addObserverForName:VIMMachineSettingsChanged object:fixture.machine queue:nil
                                 usingBlock:^(NSNotification *note) {
        edits++;
        NSError *error = nil;
        NSDictionary *values = [fixture.machine editableConfigurationWithError:&error];
        CHECK(!error && [values[@"SharedFoldersEnabled"] isEqual:@NO] &&
              [note.userInfo[@"Keys"] isEqual:[NSSet setWithObject:@"SharedFoldersEnabled"]],
              "Deliver just the committed key after releasing the configuration lock");
    }];
    @try {
        VIMMachine *reader = [VIMMachine loadURL:fixture.machine.URL error:nil];
        VIMConfigurationWindow *editor = [[VIMConfigurationWindow alloc] initWithMachine:reader];
        VIMConfigurationWindow *sibling = [[VIMConfigurationWindow alloc] initWithMachine:other.machine];
        for (VIMConfigurationWindow *window in @[editor, sibling])
            [window selectSection:[[NSToolbarItem alloc] initWithItemIdentifier:@"Sharing"]];
        NSButton *button = editor.fields[@"SharedFoldersEnabled"];
        NSButton *untouched = sibling.fields[@"SharedFoldersEnabled"];
        CHECK(button.state && untouched.state, "Both editors begin with sharing enabled");
        CHECK([fixture.machine saveSettings:@{@"SharedFoldersEnabled":@NO} error:nil] &&
              ![fixture.machine saveSettings:@{@"SharedFoldersEnabled":@2} error:nil],
              "Stage one accepted and one rejected edit");
        CHECK(edits == 1 && !scans && editor.machine == reader &&
              button == editor.fields[@"SharedFoldersEnabled"] && !button.state &&
              untouched == sibling.fields[@"SharedFoldersEnabled"] && untouched.state,
              "Update the matching checkmark in place without re-entry or a library scan");
        [editor close];
        [sibling close];
    } @finally {
        [center removeObserver:settings];
        [center removeObserver:library];
        [fixture tearDown];
        [other tearDown];
    }
}

static void CheckQueuedSettingsInEditor(void) {
    WindowsSharingFixture *fixture = [[WindowsSharingFixture alloc] initWithMachineClass:VIMMachine.class
                                                                              legacyOnly:NO locked:YES];
    @try {
        VIMMachine *machine = fixture.machine;
        NSURL *pending = [machine.URL URLByAppendingPathComponent:@"State/PendingConfiguration.plist"];
        NSDictionary *queue = @{@"Settings":@{@"Description":@"Queued description", @"CPUCount":@0}};
        CHECK([queue writeToURL:pending atomically:YES], "Seed a mixed queue");
        VIMConfigurationWindow *editor = [[VIMConfigurationWindow alloc] initWithMachine:machine];
        for (NSString *section in @[@"General", @"Sharing"]) {
            [editor selectSection:[[NSToolbarItem alloc] initWithItemIdentifier:section]];
            CHECK(!editor.feedback.hidden && [editor.feedback.stringValue containsString:@"CPUCount"],
                  "Show the blocked setting in %@", section);
            if ([section isEqual:@"General"])
                CHECK([editor.descriptionEditor.string isEqual:@"Queued description"], "Display the independent valid group");
        }
        CHECK([fixture.snapshot[@"Pending"] isEqual:queue], "Moving between panes must not change the queue");
        NSMutableDictionary *replacement = [machine.configuration mutableCopy];
        replacement[@"Identifier"] = NSUUID.UUID.UUIDString;
        CHECK([replacement writeToURL:[machine.URL URLByAppendingPathComponent:@"Machine.plist"] atomically:YES],
              "Replace the machine at the same URL");
        [editor sessionStateChanged:nil];
        CHECK([editor.machine.configuration[@"Identifier"] isEqual:machine.configuration[@"Identifier"]],
              "A refresh cannot retarget the open editor to a different machine");
        [editor close];
    } @finally { [fixture tearDown]; }
}

int main(void) { @autoreleasepool {
    [NSApplication sharedApplication];
    [NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
    CheckQueuedSettingsInEditor();
    CheckPreferenceNotifications();
    CheckFocusedVsync();

    // --- 3(a) Windows Natural Scrolling & momentumPhase cancellation ---
    VIMMetalView *view = [[VIMMetalView alloc] initWithFrame:NSMakeRect(0, 0, 64, 64)];
    NSMutableArray *events = [NSMutableArray array];
    view.inputHandler = ^(NSArray *batch) { [events addObjectsFromArray:batch]; };

    SEL getNat = NSSelectorFromString(@"guestHasNaturalScrolling");
    SEL setNat = NSSelectorFromString(@"setGuestHasNaturalScrolling:");
    BOOL hasNatProp = [view respondsToSelector:getNat] && [view respondsToSelector:setNat];
    CHECK(hasNatProp, "VIMMetalView must expose guestHasNaturalScrolling property");

    if (hasNatProp) {
        BOOL defaultNat = ((BOOL (*)(id, SEL))objc_msgSend)(view, getNat);
        CHECK(defaultNat == YES, "VIMMetalView.guestHasNaturalScrolling must default to YES for Lion+ macOS");
        ((void (*)(id, SEL, BOOL))objc_msgSend)(view, setNat, NO);
    }

    VIMTDDWheelEvent *ev = [VIMTDDWheelEvent new];
    ev.precise = YES; ev.inverted = YES; ev.x = -2; ev.y = 1;
    ev.gesturePhase = NSEventPhaseChanged; ev.gestureMomentumPhase = NSEventPhaseNone;
    [view scrollWheel:ev];
    CHECK(events.count == 6, "Expected 6 button events for diagonal scroll, got %lu", (unsigned long)events.count);
    if (events.count >= 6) {
        CHECK([events[0][@"data"][@"button"] isEqual:@"wheel-right"],
              "Windows natural scroll horizontal inverted backwards: got %@ expected wheel-right", events[0][@"data"][@"button"]);
        CHECK([events[4][@"data"][@"button"] isEqual:@"wheel-up"],
              "Windows natural scroll vertical inverted backwards: got %@ expected wheel-up", events[4][@"data"][@"button"]);
    }

    if (hasNatProp) {
        [events removeAllObjects];
        ((void (*)(id, SEL, BOOL))objc_msgSend)(view, setNat, YES);
        [view scrollWheel:ev];
        CHECK(events.count == 6, "Expected 6 events for Lion+ scroll, got %lu", (unsigned long)events.count);
        if (events.count >= 6) {
            CHECK([events[0][@"data"][@"button"] isEqual:@"wheel-left"] &&
                  [events[4][@"data"][@"button"] isEqual:@"wheel-down"],
                  "Lion+ natural scroll must un-invert once (got %@, %@)",
                  events[0][@"data"][@"button"], events[4][@"data"][@"button"]);
        }
    }

    [events removeAllObjects];
    [view releaseInputCapture];
    [events removeAllObjects];
    ev.inverted = NO; ev.x = 0; ev.y = 0.8;
    ev.gesturePhase = NSEventPhaseNone; ev.gestureMomentumPhase = NSEventPhaseNone;
    [view scrollWheel:ev];
    CHECK(events.count == 0, "Sub-detent scroll should accumulate");
    ev.gesturePhase = NSEventPhaseNone; ev.gestureMomentumPhase = NSEventPhaseCancelled; ev.y = 0.0;
    [view scrollWheel:ev];
    ev.gesturePhase = NSEventPhaseNone; ev.gestureMomentumPhase = NSEventPhaseNone; ev.y = 0.2;
    [view scrollWheel:ev];
    CHECK(events.count == 0, "momentumPhase == NSEventPhaseCancelled must clear wheel remainder (got %lu leaked events)", (unsigned long)events.count);

    // --- 3(b) VIMSession Windows Edit Ctrl shortcuts & Ctrl+Shift+Esc Force Quit ---
    VIMSession *session = [VIMSession alloc];
    VIMTDDMockMachine *winMachine = [VIMTDDMockMachine new];
    winMachine.guest = @"win7";
    winMachine.windowsGuest = YES;
    VIMTDDMockControl *control = [VIMTDDMockControl new];
    [session setValue:winMachine forKey:@"machine"];
    [session setValue:control forKey:@"control"];
    [session setValue:view forKey:@"displayView"];

    NSArray *expUndo = @[@"ctrl", @"z"];
    NSArray *expCut = @[@"ctrl", @"x"];
    NSArray *expCopy = @[@"ctrl", @"c"];
    NSArray *expPaste = @[@"ctrl", @"v"];
    NSArray *expSelectAll = @[@"ctrl", @"a"];
    NSArray *expForceQuit = @[@"ctrl", @"shift", @"esc"];
    [session undo:nil];
    CHECK([LastSentQCodes(control) isEqual:expUndo],
          "Windows undo must send ctrl+z, got %@", LastSentQCodes(control));
    [session cut:nil];
    CHECK([LastSentQCodes(control) isEqual:expCut],
          "Windows cut must send ctrl+x, got %@", LastSentQCodes(control));
    [session copy:nil];
    CHECK([LastSentQCodes(control) isEqual:expCopy],
          "Windows copy must send ctrl+c, got %@", LastSentQCodes(control));
    [session paste:nil];
    CHECK([LastSentQCodes(control) isEqual:expPaste],
          "Windows paste must send ctrl+v, got %@", LastSentQCodes(control));
    [session selectAll:nil];
    CHECK([LastSentQCodes(control) isEqual:expSelectAll],
          "Windows selectAll must send ctrl+a, got %@", LastSentQCodes(control));
    [session sendForceQuitKey:session];
    CHECK([LastSentQCodes(control) isEqual:expForceQuit],
          "Windows Force Quit must send ctrl+shift+esc, got %@", LastSentQCodes(control));

    VIMTDDMockMachine *macMachine = [VIMTDDMockMachine new];
    macMachine.guest = @"mojave";
    macMachine.windowsGuest = NO;
    [session setValue:macMachine forKey:@"machine"];
    NSArray *expMacCopy = @[@"meta_l", @"c"];
    NSArray *expMacFQ = @[@"meta_l", @"alt", @"esc"];
    [session copy:nil];
    CHECK([LastSentQCodes(control) isEqual:expMacCopy],
          "macOS copy must keep meta_l+c, got %@", LastSentQCodes(control));
    [session sendForceQuitKey:session];
    CHECK([LastSentQCodes(control) isEqual:expMacFQ],
          "macOS Force Quit must keep meta_l+alt+esc, got %@", LastSentQCodes(control));

    NSString *sessionSource = [NSString stringWithContentsOfFile:@"Source/VirtualIntelMac/VIMSession.m"
                                                        encoding:NSUTF8StringEncoding error:nil];
    CHECK([sessionSource containsString:@"self.displayView.guestHasNaturalScrolling="],
          "VIMSession.m must configure displayView.guestHasNaturalScrolling during launch");

    // --- 5(a) VIMMetalView Relative Mouse Mode & guest cursor tracking ---
    SEL getSupRel = NSSelectorFromString(@"supportsRelativeMouseMode");
    SEL setSupRel = NSSelectorFromString(@"setSupportsRelativeMouseMode:");
    SEL getRel = NSSelectorFromString(@"relativeMouseMode");
    SEL setRel = NSSelectorFromString(@"setRelativeMouseMode:");
    SEL setTrackPos = NSSelectorFromString(@"setGuestCursorTrackedPosition:");
    SEL setRelObs = NSSelectorFromString(@"setRelativeMouseModeObserver:");
    CHECK([VIMMetalView instancesRespondToSelector:getSupRel] && [VIMMetalView instancesRespondToSelector:setSupRel],
          "VIMMetalView must expose supportsRelativeMouseMode (upstream 63a0b607 guard)");
    CHECK([VIMMetalView instancesRespondToSelector:getRel] && [VIMMetalView instancesRespondToSelector:setRel],
          "VIMMetalView must expose relativeMouseMode");
    CHECK([VIMMetalView instancesRespondToSelector:setRelObs],
          "VIMMetalView must expose relativeMouseModeObserver");
    CHECK([VIMMetalView instancesRespondToSelector:setTrackPos],
          "VIMMetalView must expose setGuestCursorTrackedPosition: for guest cursor (x, y) tracking");

    // --- 5(b) VIMDisplayConnection CURSOR_STATE with guest (x, y) ---
    {
        VIMTDDTrackingView *trackView = [[VIMTDDTrackingView alloc] initWithFrame:NSMakeRect(0, 0, 320, 200)];
        __block NSError *connErr = nil;
        NSError *initErr = nil;
        VIMDisplayConnection *conn = [[VIMDisplayConnection alloc] initWithView:trackView failure:^(NSError *err) {
            connErr = err;
        } error:&initErr];
        CHECK(conn != nil && !initErr, "Display connection init failed: %@", initErr);
        if (conn) {
            char tmpfb[] = "/tmp/vim-tdd-fb.XXXXXX";
            int memfd = mkstemp(tmpfb);
            unlink(tmpfb);
            CHECK(memfd >= 0 && ftruncate(memfd, (off_t)(8192ULL * 8192 * 4)) == 0, "Create sparse frame fd");
            int sock = socket(AF_UNIX, SOCK_STREAM, 0);
            struct sockaddr_un addr = { .sun_family = AF_UNIX };
            strlcpy(addr.sun_path, conn.socketPath.fileSystemRepresentation, sizeof(addr.sun_path));
            CHECK(sock >= 0 && connect(sock, (struct sockaddr *)&addr, sizeof(addr)) == 0, "Connect to display socket");
            CHECK(SendHelloWithFD(sock, memfd), "Send HELLO");
            close(memfd);
            // Send CURSOR_STATE carrying guest cursor (x=160, y=90) in height/stride.
            AppleGFXAppMessage cstate = {
                .magic = APPLE_GFX_APP_MAGIC,
                .operation = APPLE_GFX_APP_CURSOR_STATE,
                .width = 1,
                .height = 160,
                .stride = 90,
            };
            CHECK(write(sock, &cstate, sizeof(cstate)) == (ssize_t)sizeof(cstate), "Write CURSOR_STATE(x,y)");
            NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:1.5];
            while (!trackView.trackedPosCalled && !connErr && deadline.timeIntervalSinceNow > 0) {
                [NSRunLoop.mainRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.01]];
            }
            CHECK(!connErr, "VIMDisplayConnection must accept CURSOR_STATE with nonzero (x,y), got error: %@", connErr);
            CHECK(trackView.trackedPosCalled &&
                  trackView.lastTrackedPos.x == 160 && trackView.lastTrackedPos.y == 90,
                  "VIMDisplayConnection must forward CURSOR_STATE (160, 90) to setGuestCursorTrackedPosition: (called=%d pos=%@)",
                  trackView.trackedPosCalled, NSStringFromPoint(trackView.lastTrackedPos));
            close(sock);
            [conn stop];
        }
    }

    // --- 5(c) VIMSession Vista/Win7 UHCI companions + usb-mouse + selectPointerDevice ---
    CHECK([sessionSource containsString:@"ich9-usb-ehci1,id=usb,addr=0x1d.7,multifunction=on"],
          "VIMSession.m Vista/Win7 must use ich9-usb-ehci1 on PCI 0x1d.7 multifunction");
    CHECK([sessionSource containsString:@"ich9-usb-uhci1,masterbus=usb.0,firstport=0,addr=0x1d.0,multifunction=on"] &&
          [sessionSource containsString:@"ich9-usb-uhci2,masterbus=usb.0,firstport=2,addr=0x1d.1,multifunction=on"] &&
          [sessionSource containsString:@"ich9-usb-uhci3,masterbus=usb.0,firstport=4,addr=0x1d.2,multifunction=on"],
          "VIMSession.m Vista/Win7 must attach ich9-usb-uhci1..3 companions to usb.0 on 0x1d.0..2");
    CHECK([sessionSource containsString:@"usb-mouse,id=relative-mouse,bus=usb.0"],
          "VIMSession.m Vista/Win7 must attach usb-mouse relative pointer on usb.0");
    CHECK([sessionSource containsString:@"usb-mouse,id=relative-mouse,bus=usb2.0,port=2"],
          "VIMSession.m preMetalGuest must attach usb-mouse relative pointer on usb2.0 port 2");

    NSString *vimDisplaySrc = [NSString stringWithContentsOfFile:@"Source/vendor/qemu/ui/vim-display.c"
                                                        encoding:NSUTF8StringEncoding error:nil];
    CHECK([vimDisplaySrc containsString:@"s->cursor_x ="] &&
          [vimDisplaySrc containsString:@"s->cursor_y ="] &&
          [vimDisplaySrc containsString:@"if (!s->cursor_owned)"],
          "vim-display.c must forward cursor_x/cursor_y while preserving cursor_owned 3-state guard");

    SEL supRelSessionSel = NSSelectorFromString(@"supportsRelativeMouse");
    SEL selectPtrSel = NSSelectorFromString(@"selectPointerDeviceWithCompletion:");
    SEL toggleRelSel = NSSelectorFromString(@"toggleRelativeMouse:");
    CHECK([VIMSession instancesRespondToSelector:supRelSessionSel],
          "VIMSession must implement supportsRelativeMouse");
    CHECK([VIMSession instancesRespondToSelector:selectPtrSel],
          "VIMSession must implement selectPointerDeviceWithCompletion:");
    CHECK([VIMSession instancesRespondToSelector:toggleRelSel],
          "VIMSession must implement toggleRelativeMouse:");

    if ([VIMSession instancesRespondToSelector:supRelSessionSel] &&
        [VIMSession instancesRespondToSelector:selectPtrSel] &&
        [VIMSession instancesRespondToSelector:toggleRelSel] &&
        [VIMMetalView instancesRespondToSelector:setRel] &&
        [VIMMetalView instancesRespondToSelector:setSupRel]) {
        VIMTDDKeyWindow *kwin = [[VIMTDDKeyWindow alloc] initWithContentRect:NSMakeRect(0, 0, 100, 100)
                                                                   styleMask:NSWindowStyleMaskTitled
                                                                     backing:NSBackingStoreBuffered defer:NO];
        VIMTDDActiveMetalView *rview = [[VIMTDDActiveMetalView alloc] initWithFrame:NSMakeRect(0, 0, 100, 100)];
        rview.inputHandler = ^(NSArray *b){ (void)b; };
        kwin.contentView = rview;
        [kwin makeFirstResponder:rview];
        [session setValue:rview forKey:@"displayView"];
        VIMTDDMockTask *mockTask = [VIMTDDMockTask new];
        mockTask.running = YES;
        [session setValue:mockTask forKey:@"task"];

        // Win7 supports relative mouse; Mojave does not.
        [session setValue:winMachine forKey:@"machine"];
        BOOL winSup = ((BOOL (*)(id, SEL))objc_msgSend)(session, supRelSessionSel);
        CHECK(winSup == YES, "Win7 session must support relative mouse");

        [session setValue:macMachine forKey:@"machine"];
        BOOL mojaveSup = ((BOOL (*)(id, SEL))objc_msgSend)(session, supRelSessionSel);
        CHECK(mojaveSup == NO, "Mojave (Metal macOS) must NOT support relative mouse");
        ((void (*)(id, SEL, BOOL))objc_msgSend)(rview, setSupRel, NO);
        ((void (*)(id, SEL, id))objc_msgSend)(session, toggleRelSel, nil);
        BOOL relOnMojave = ((BOOL (*)(id, SEL))objc_msgSend)(rview, getRel);
        CHECK(relOnMojave == NO, "toggleRelativeMouse: on unsupported guest must stay NO");

        // Deterministic pointer selection on Win7:
        // Absolute mode -> QEMU HID Tablet (idx 4)
        // Relative mode -> QEMU HID Mouse (idx 5), NOT QEMU PS/2 Mouse (idx 2)!
        [session setValue:winMachine forKey:@"machine"];
        ((void (*)(id, SEL, BOOL))objc_msgSend)(rview, setSupRel, YES);
        control.mockMice = @[
            @{@"index": @2, @"name": @"QEMU PS/2 Mouse", @"absolute": @NO, @"current": @YES},
            @{@"index": @4, @"name": @"QEMU HID Tablet", @"absolute": @YES, @"current": @NO},
            @{@"index": @5, @"name": @"QEMU HID Mouse", @"absolute": @NO, @"current": @NO},
        ];
        [control.commands removeAllObjects];
        ((void (*)(id, SEL, BOOL))objc_msgSend)(rview, setRel, NO);
        __block BOOL absDone = NO;
        ((void (*)(id, SEL, void (^)(void)))objc_msgSend)(session, selectPtrSel, ^{ absDone = YES; });
        CHECK(absDone, "selectPointerDeviceWithCompletion: must invoke completion in absolute mode");
        NSDictionary *absCmd = control.commands.lastObject;
        CHECK([absCmd[@"command"] isEqual:@"human-monitor-command"] &&
              [absCmd[@"arguments"][@"command-line"] isEqual:@"mouse_set 4"],
              "Absolute mode must select QEMU HID Tablet (mouse_set 4), got %@", absCmd);

        [control.commands removeAllObjects];
        ((void (*)(id, SEL, BOOL))objc_msgSend)(rview, setRel, YES);
        __block BOOL relDone = NO;
        ((void (*)(id, SEL, void (^)(void)))objc_msgSend)(session, selectPtrSel, ^{ relDone = YES; });
        CHECK(relDone, "selectPointerDeviceWithCompletion: must invoke completion in relative mode");
        NSDictionary *relCmd = control.commands.lastObject;
        CHECK([relCmd[@"command"] isEqual:@"human-monitor-command"] &&
              [relCmd[@"arguments"][@"command-line"] isEqual:@"mouse_set 5"],
              "Relative mode must prefer QEMU HID Mouse (mouse_set 5) over PS/2 Mouse, got %@", relCmd);

        ((void (*)(id, SEL, BOOL))objc_msgSend)(rview, setRel, NO);
        kwin.contentView = nil;
    }

    // --- A1: VM Pause / Resume (stop / cont) & Toolbar / Menu / Context-Menu / PerfMonitor Linkage ---
    {
        VIMTDDMockMachine *vm = [VIMTDDMockMachine new];
        vm.guest = @"win7";
        vm.windowsGuest = YES;
        vm.name = @"PauseTestWin7";
        vm.configuration = @{@"Identifier": @"tdd-pause-win7", @"CPUCount": @4, @"MemoryMiB": @4096};
        vm.editableConfiguration = vm.configuration;

        [VIMSession showMachineWindow:(VIMMachine *)vm];
        VIMSession *pauseSession = (VIMSession *)[NSApp.windows filteredArrayUsingPredicate:
            [NSPredicate predicateWithBlock:^BOOL(NSWindow *w, NSDictionary *b) {
                (void)b;
                return [w.windowController isKindOfClass:VIMSession.class] && [w.title isEqualToString:@"PauseTestWin7"];
            }]].firstObject.windowController;
        CHECK(pauseSession != nil, "showMachineWindow must register VIMSession for PauseTestWin7");

        if (pauseSession) {
            VIMTDDRefreshWindow *pwin = [[VIMTDDRefreshWindow alloc] initWithContentRect:NSMakeRect(0, 0, 640, 480)
                                                                               styleMask:NSWindowStyleMaskTitled
                                                                                 backing:NSBackingStoreBuffered defer:NO];
            pwin.mockKey = YES;
            pwin.windowController = pauseSession;
            pauseSession.window = pwin;

            VIMTDDActiveMetalView *pview = [[VIMTDDActiveMetalView alloc] initWithFrame:NSMakeRect(0, 0, 640, 480)];
            pwin.contentView = pview;
            [pwin makeFirstResponder:pview];

            VIMTDDMockTask *ptask = [VIMTDDMockTask new];
            ptask.running = YES;
            VIMTDDMockControl *pctl = [VIMTDDMockControl new];
            [pauseSession setValue:ptask forKey:@"task"];
            [pauseSession setValue:pctl forKey:@"control"];
            [pauseSession setValue:pview forKey:@"displayView"];
            NSTextField *statusField = [NSTextField labelWithString:@"Running"];
            [pauseSession setValue:statusField forKey:@"status"];
            NSButton *shutBtn = [NSButton buttonWithTitle:@"Shut Down" target:pauseSession action:@selector(shutdown:)];
            shutBtn.enabled = YES;
            [pauseSession setValue:shutBtn forKey:@"shutdownButton"];
            [pauseSession installWindowControls:YES];

            [pauseSession installInputHandler];
            VIMInputCoalescer *input = [pauseSession valueForKey:@"inputCoalescer"];
            input.clockProvider = ^{ return 100.0; };
            pctl.mockMice = control.mockMice;
            [pview captureInput];
            [pauseSession refreshRunState];

            // Attach Performance Monitor
            VIMPerformanceMonitorController *perfMon = [VIMSession showPerformanceMonitorForMachine:(VIMMachine *)vm relativeToWindow:pwin];
            [perfMon.window orderOut:nil];

            // Set up top menu bar with VIMMenuController
            NSMenu *mainMenu = [NSMenu new];
            NSArray *menuIds = @[@"vim.app", @"vim.file", @"vim.edit", @"vim.view", @"vim.window", @"vim.help"];
            NSArray *menuTitles = @[@"ChimeraVM", @"File", @"Edit", @"View", @"Window", @"Help"];
            for (NSUInteger i = 0; i < menuIds.count; i++) {
                NSMenuItem *mi = [[NSMenuItem alloc] initWithTitle:menuTitles[i] action:nil keyEquivalent:@""];
                mi.identifier = menuIds[i];
                mi.submenu = [[NSMenu alloc] initWithTitle:menuTitles[i]];
                [mainMenu addItem:mi];
            }
            NSApp.mainMenu = mainMenu;
            VIMTDDMockLibrary *mockLib = [VIMTDDMockLibrary new];
            mockLib.mockSelected = (VIMMachine *)vm;
            VIMMenuController *menuCtrl = [[VIMMenuController alloc] initWithLibrary:mockLib];
            [menuCtrl buildGuestMenus:pauseSession];

            // Verify initial running state in toolbar, menu, and context menu
            CHECK(!pauseSession.isPaused, "Initial running session must not be paused");
            CHECK(![VIMSession isPausedMachine:(VIMMachine *)vm], "isPausedMachine must be NO when running");
            NSToolbarItem *pauseToolbarItem = nil;
            for (NSToolbarItem *ti in pwin.toolbar.items) {
                if ([ti.itemIdentifier isEqualToString:@"GuestPause"]) pauseToolbarItem = ti;
            }
            CHECK(pauseToolbarItem != nil, "Running toolbar must include GuestPause toggle item");
            CHECK([pauseToolbarItem.label isEqualToString:@"Pause"], "Toolbar item label when running must be Pause, got %@", pauseToolbarItem.label);
            CHECK([pauseToolbarItem.image.accessibilityDescription isEqualToString:@"Pause"], "Toolbar item icon must indicate Pause");

            NSMenuItem *menuPauseItem = nil;
            for (NSMenuItem *mi in menuCtrl.actionsItem.submenu.itemArray) {
                if (mi.action == @selector(togglePause:)) menuPauseItem = mi;
            }
            CHECK(menuPauseItem != nil, "Actions/Machine menu must include togglePause: item");
            CHECK([menuPauseItem.title isEqualToString:@"Pause"], "Menu item title when running must be Pause, got %@", menuPauseItem.title);
            CHECK([menuPauseItem.keyEquivalent isEqualToString:@"p"] &&
                  menuPauseItem.keyEquivalentModifierMask == (NSEventModifierFlagControl | NSEventModifierFlagCommand),
                  "Menu item must bind Ctrl+Cmd+P");
            CHECK([pauseSession validateMenuItem:menuPauseItem] && [menuPauseItem.title isEqualToString:@"Pause"],
                  "validateMenuItem: must enable Pause item when running");

            NSMenu *ctxMenu = [[NSMenu alloc] initWithTitle:@"Context"];
            [mockLib menuNeedsUpdate:ctxMenu];
            NSMenuItem *ctxPauseItem = nil;
            for (NSMenuItem *mi in ctxMenu.itemArray) {
                if (mi.action == @selector(togglePauseSelectedMachine:)) ctxPauseItem = mi;
            }
            CHECK(ctxPauseItem != nil && [ctxPauseItem.title isEqualToString:@"Pause"],
                  "VM list context menu must show Pause when running, got %@", ctxPauseItem.title);

            // Exercise the same guard, pointer selection and dispatch as a live session.
            [pctl.commands removeAllObjects];
            NSMutableSet *pressed = [pview valueForKey:@"pressedKeys"];
            [pview sendKey:@"shift" down:YES];
            [pview sendKey:@"a" down:YES];
            pview.inputHandler(@[LeftButton(YES)]);
            NSDictionary *motion = @{@"type": @"abs", @"data": @{@"axis": @"x", @"value": @2345}};
            pview.inputHandler(@[motion]);
            CHECK(pressed.count == 2 && input.hasPendingPointerMove &&
                  [pctl.commands.lastObject[@"arguments"][@"events"] isEqual:@[LeftButton(YES)]],
                  "Hold Shift+A and left button with outstanding motion");
            NSUInteger beforePause = pctl.commands.count;

            // 1) running -> stop pending -> paused
            pctl.holdCommand = @"stop";
            [pauseSession togglePause:pauseToolbarItem];
            [pctl trace:@"held-input"];
            NSDictionary *batch = beforePause < pctl.commands.count ? pctl.commands[beforePause] : nil;
            NSArray *releases = batch[@"arguments"][@"events"];
            CHECK([batch[@"command"] isEqual:@"input-send-event"] && [releases.firstObject isEqual:motion] && [releases containsObject:KeyEvent(@"a", NO)] &&
                  [releases containsObject:KeyEvent(@"shift", NO)] && [releases containsObject:LeftButton(NO)] &&
                  !input.hasPendingPointerMove, "Motion, key, modifier and button releases must reach QMP before stop");
            CHECK(pressed.count == 0, "Pause must release all pressed guest keys");
            CHECK(!pauseSession.isPaused && !pauseToolbarItem.enabled && [pauseToolbarItem.label isEqual:@"Pause"],
                  "Pending stop keeps the confirmed running state");
            [pauseSession togglePause:pauseToolbarItem];
            CHECK(pctl.commands.count == beforePause + 2 && [pctl.commands.lastObject[@"command"] isEqual:@"stop"],
                  "Exactly one release batch and one stop");
            CheckBlockedInput(pauseSession, pview, pctl);
            [pctl replyWithError:nil];
            CheckBlockedInput(pauseSession, pview, pctl);
            CHECK(pauseSession.isPaused, "Session must transition to isPaused=YES after stop");
            CHECK([VIMSession isPausedMachine:(VIMMachine *)vm], "isPausedMachine must be YES after stop");
            CHECK([[pauseSession valueForKey:@"lastRunState"] isEqualToString:@"paused"], "lastRunState must be paused");
            CHECK([[VIMSession statusForMachine:(VIMMachine *)vm] isEqualToString:@"Paused"], "statusForMachine must report Paused");
            CHECK([statusField.stringValue isEqualToString:@"Paused"], "Window status field must report Paused");
            CHECK([pwin.subtitle isEqualToString:@"Paused"], "Window subtitle/status bar must report Paused, got %@", pwin.subtitle);
            CHECK([pauseToolbarItem.label isEqualToString:@"Resume"],
                  "Toolbar item label when paused must be Resume, got %@", pauseToolbarItem.label);
            CHECK([pauseToolbarItem.image.accessibilityDescription isEqualToString:@"Resume"],
                  "Toolbar item icon must switch to Resume (play.fill)");
            CHECK([pauseSession validateMenuItem:menuPauseItem] &&
                  [menuPauseItem.title isEqualToString:@"Resume"] &&
                  menuPauseItem.state == NSControlStateValueOn,
                  "Menu item must dynamically sync to Resume when paused");

            [menuCtrl buildGuestMenus:pauseSession];
            menuPauseItem = nil;
            for (NSMenuItem *mi in menuCtrl.actionsItem.submenu.itemArray) {
                if (mi.action == @selector(togglePause:)) menuPauseItem = mi;
            }
            CHECK([menuPauseItem.title isEqualToString:@"Resume"], "Rebuilt Actions menu must show Resume when paused");

            [ctxMenu removeAllItems];
            [mockLib menuNeedsUpdate:ctxMenu];
            ctxPauseItem = nil;
            for (NSMenuItem *mi in ctxMenu.itemArray) {
                if (mi.action == @selector(togglePauseSelectedMachine:)) ctxPauseItem = mi;
            }
            CHECK(ctxPauseItem != nil && [ctxPauseItem.title isEqualToString:@"Resume"],
                  "VM list context menu must show Resume when paused, got %@", ctxPauseItem.title);

            NSDictionary *pausedSnap = [pauseSession performanceMonitorSnapshot];
            CHECK([pausedSnap[@"vmPaused"] boolValue] == YES && [pausedSnap[@"runState"] isEqualToString:@"paused"],
                  "Perf Monitor snapshot must reflect vmPaused=YES and runState=paused");
            [perfMon sampleNow];
            NSView *dot = [perfMon valueForKey:@"statusDot"];
            NSTextField *metaLbl = [perfMon valueForKey:@"vmMetaLabel"];
            CHECK([dot valueForKey:@"dotColor"] == NSColor.systemOrangeColor, "Perf Monitor status dot must be orange when paused");
            CHECK([metaLbl.stringValue containsString:@"Paused"] || [metaLbl.stringValue containsString:@"已暂停"],
                  "Perf Monitor meta label must indicate Paused, got %@", metaLbl.stringValue);

            // 2) paused -> cont -> running
            [pctl.commands removeAllObjects];
            [pview releaseInputCapture];
            CHECK(!pview.inputCaptured, "Setup check: inputCaptured cleared before resume");
            pctl.holdCommand = @"cont";
            [pauseSession togglePause:pauseToolbarItem];
            [pauseSession togglePause:pauseToolbarItem];
            CHECK(pauseSession.isPaused && !pauseToolbarItem.enabled && pctl.commands.count == 1,
                  "Pending resume keeps the confirmed paused state and rejects duplicate requests");
            CheckBlockedInput(pauseSession, pview, pctl);
            [pctl replyWithError:nil];
            [pctl trace:@"resume"];
            CHECK(!pauseSession.isPaused, "Session must transition back to isPaused=NO after cont");
            CHECK([[pauseSession valueForKey:@"lastRunState"] isEqualToString:@"running"], "lastRunState must be running after resume");
            CHECK([statusField.stringValue isEqualToString:@"Running"], "Status field must return to Running");
            CHECK([pwin.subtitle isEqualToString:@""], "Window subtitle must clear after resume, got %@", pwin.subtitle);

            BOOL sentCont = NO, queriedStatus = NO;
            for (NSDictionary *cmd in pctl.commands) {
                if ([cmd[@"command"] isEqual:@"cont"]) sentCont = YES;
                if ([cmd[@"command"] isEqual:@"query-status"]) queriedStatus = YES;
            }
            CHECK(sentCont && queriedStatus, "Resume must send QMP cont and refreshRunState (query-status)");
            CHECK(pview.inputCaptured && pwin.firstResponder == pview,
                  "Resume must restore window input capture and firstResponder");
            CheckFreshKey(pview, pctl);
            CHECK([pauseToolbarItem.label isEqualToString:@"Pause"],
                  "Toolbar item must switch back to Pause after resume");
            CHECK([pauseSession validateMenuItem:menuPauseItem] &&
                  [menuPauseItem.title isEqualToString:@"Pause"] &&
                  menuPauseItem.state == NSControlStateValueOff,
                  "Menu item must switch back to Pause after resume");

            [ctxMenu removeAllItems];
            [mockLib menuNeedsUpdate:ctxMenu];
            ctxPauseItem = nil;
            for (NSMenuItem *mi in ctxMenu.itemArray) {
                if (mi.action == @selector(togglePauseSelectedMachine:)) ctxPauseItem = mi;
            }
            CHECK(ctxPauseItem != nil && [ctxPauseItem.title isEqualToString:@"Pause"],
                  "VM list context menu must switch back to Pause after resume");

            NSDictionary *resumedSnap = [pauseSession performanceMonitorSnapshot];
            CHECK([resumedSnap[@"vmPaused"] boolValue] == NO && [resumedSnap[@"runState"] isEqualToString:@"running"],
                  "Perf Monitor snapshot must reflect vmPaused=NO and runState=running");
            [perfMon sampleNow];
            CHECK([dot valueForKey:@"dotColor"] == NSColor.systemGreenColor, "Perf Monitor status dot must return to green when running");

            [perfMon close];
            [pauseSession setValue:nil forKey:@"performanceMonitor"];
            // A release alone never starts a device query. Suppress just the
            // AppKit error sheets during the two injected transport failures.
            NSError *failure = [NSError errorWithDomain:@"T15" code:1 userInfo:nil];
            Method sheet = class_getInstanceMethod(NSAlert.class, @selector(beginSheetModalForWindow:completionHandler:));
            __block NSUInteger errors = 0;
            IMP captureError = imp_implementationWithBlock(^(NSAlert *alert, NSWindow *window, id completion) {
                errors++;
            });
            IMP original = method_setImplementation(sheet, captureError);
            [pauseSession setValue:@NO forKey:@"pointerDeviceSynced"];
            [pctl.commands removeAllObjects];
            pctl.holdCommand = @"stop";
            [pauseSession togglePause:pauseToolbarItem];
            CheckBlockedInput(pauseSession, pview, pctl);
            [pctl replyWithError:failure];
            [pctl trace:@"failed-stop"];
            CHECK(!pauseSession.isPaused && pauseToolbarItem.enabled &&
                  ([[pctl.commands valueForKey:@"command"] isEqual:@[@"input-send-event", @"stop"]]) &&
                  [pctl.commands.firstObject[@"arguments"][@"events"] containsObject:LeftButton(NO)],
                  "Failed stop restores running input and a release-only batch skips pointer selection");
            CheckFreshKey(pview, pctl);
            [pctl.commands removeAllObjects];
            [pauseSession togglePause:pauseToolbarItem];
            pctl.holdCommand = @"cont";
            [pauseSession togglePause:pauseToolbarItem];
            [pctl replyWithError:failure];
            CHECK(pauseSession.isPaused && pauseToolbarItem.enabled && [pauseToolbarItem.label isEqual:@"Resume"],
                  "Failed cont stays paused and enables retry");
            CheckBlockedInput(pauseSession, pview, pctl);
            method_setImplementation(sheet, original);
            imp_removeBlock(captureError);
            CHECK(errors == 2, "Both transition errors must be presented");
            [pauseSession togglePause:pauseToolbarItem];
            [pctl trace:@"stop-retry-failed-cont-cont-retry"];
            CHECK(!pauseSession.isPaused && pview.inputCaptured && pwin.firstResponder == pview,
                  "Successful retry restores focus and capture");
            CheckFreshKey(pview, pctl);

            for (NSString *delayed in @[@"query-mice", @"human-monitor-command"]) {
                [pauseSession setValue:@NO forKey:@"pointerDeviceSynced"];
                [pctl.commands removeAllObjects];
                pctl.holdCommand = delayed;
                pview.inputHandler(@[LeftButton(YES)]);
                CHECK(pctl.heldReply != nil, "Must defer %@", delayed);
                [pauseSession togglePause:pauseToolbarItem];
                CHECK(pauseSession.isPaused && pctl.commands.count >= 2 && [pctl.commands.lastObject[@"command"] isEqual:@"stop"] &&
                      [pctl.commands[pctl.commands.count - 2][@"arguments"][@"events"] containsObject:LeftButton(NO)],
                      "Release precedes stop even with delayed %@", delayed);
                // Return after stop in one case and after resume in the other.
                if ([delayed isEqual:@"human-monitor-command"]) [pauseSession togglePause:pauseToolbarItem];
                NSUInteger submitted = pctl.commands.count;
                [pctl replyWithError:nil];
                [pctl trace:delayed];
                CHECK(pctl.commands.count == submitted && !input.inFlightCount,
                      "Late %@ cannot select a device or replay a press", delayed);
                if (pauseSession.isPaused) [pauseSession togglePause:pauseToolbarItem];
            }
            // A fast click must not invert down/up while query-mice is pending.
            [pauseSession setValue:@NO forKey:@"pointerDeviceSynced"];
            [pctl.commands removeAllObjects];
            pctl.holdCommand = @"query-mice";
            pview.inputHandler(@[LeftButton(YES)]);
            pview.inputHandler(@[LeftButton(NO)]);
            [pctl replyWithError:nil];
            [pctl trace:@"fast-click"];
            CHECK(pctl.commands.count == 4 &&
                  [pctl.commands[2][@"arguments"][@"events"] isEqual:@[LeftButton(YES)]] &&
                  [pctl.commands[3][@"arguments"][@"events"] isEqual:@[LeftButton(NO)]],
                  "Both halves of a fast click arrive in order");

            // A status poll sent before stop or cont can no longer change the
            // confirmed state after that command has completed.
            for (NSNumber *paused in @[@YES, @NO]) {
                [pctl.commands removeAllObjects];
                pctl.holdCommand = @"query-status";
                [pauseSession refreshRunState];
                [pauseSession togglePause:pauseToolbarItem];
                [pctl replyWithError:nil];
                [pctl trace:@"late-status"];
                CHECK(pauseSession.isPaused == paused.boolValue, "Late status cannot undo a confirmed transition");
                [pauseSession refreshRunState];
            }

            // Finish a query after cleanup with a fresh connection on the same session.
            [pauseSession setValue:@NO forKey:@"pointerDeviceSynced"];
            pctl.holdCommand = @"query-mice";
            pview.inputHandler(@[LeftButton(YES)]);
            ptask.running = NO;
            [pauseSession setValue:nil forKey:@"machine"];
            [pauseSession cleanUp];
            [pauseSession setValue:vm forKey:@"machine"];
            VIMTDDMockControl *nextControl = [VIMTDDMockControl new];
            [pauseSession setValue:nextControl forKey:@"control"];
            ptask.running = YES;
            [pauseSession installInputHandler];
            [pctl replyWithError:nil];
            [nextControl trace:@"restart-before-fresh-input"];
            CHECK(!nextControl.commands.count, "Previous pointer query cannot target a restarted guest");
            CheckFreshKey(pview, nextControl);
            ptask.running = NO;
            [pauseSession setValue:nil forKey:@"task"];
            [pauseSession setValue:nil forKey:@"control"];
            pwin.contentView = nil;
            [pwin orderOut:nil];
        }
    }

    // --- A2: Host Refresh Rate Switching (Bidirectional Sync: 144 Hz -> 75 Hz -> 120 Hz) ---
    {
        NSError *toolsErr = nil;
        VIMVMwareToolsController *tools = [[VIMVMwareToolsController alloc] initWithError:&toolsErr];
        CHECK(tools != nil && !toolsErr, "VIMVMwareToolsController init failed: %@", toolsErr);
        int fd = ConnectLocalUnixSocket(tools.socketPath);
        CHECK(fd >= 0, "Failed to connect mock guest to vmport socket");

        NSDate *connDeadline = [NSDate dateWithTimeIntervalSinceNow:2.0];
        while (!tools.isConnected && connDeadline.timeIntervalSinceNow > 0) {
            [NSRunLoop.mainRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.01]];
        }
        CHECK(tools.isConnected, "VIMVMwareToolsController must connect to mock guest");

        // Drain initial STATE_SYNC
        VimVmportHostState st = {0};
        CHECK(ReadNextStateSync(fd, &st), "Must receive initial VIM_VMPORT_STATE_SYNC");

        // Report guest screen size 1920x1080 so triggerHzSyncOnQueue: can run on Hz changes
        VimVmportSvgaEvent modeEv = {
            .kind = VIM_VMPORT_SVGA_EVENT_MODE_CHANGED,
            .width = 1920,
            .height = 1080,
            .refresh_hz = 0,
        };
        VimVmportMsgHeader modeHdr = {
            .magic = VIM_VMPORT_MAGIC,
            .op = VIM_VMPORT_SVGA_EVENT,
            .seq = 1,
            .payload_len = sizeof(modeEv),
        };
        CHECK(WriteFullBytes(fd, &modeHdr, sizeof(modeHdr)) && WriteFullBytes(fd, &modeEv, sizeof(modeEv)),
              "Send SVGA MODE_CHANGED 1920x1080");
        NSDate *sizeDeadline = [NSDate dateWithTimeIntervalSinceNow:2.0];
        while (tools.guestScreenSize.width < 1920 && sizeDeadline.timeIntervalSinceNow > 0) {
            [NSRunLoop.mainRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.01]];
        }
        CHECK(tools.guestScreenSize.width == 1920 && tools.guestScreenSize.height == 1080,
              "Tools must record guestScreenSize 1920x1080, got %@", NSStringFromSize(tools.guestScreenSize));

        // Wire VIMSession + VIMTDDRefreshWindow + VIMTDDMockScreen + VIMMetalView + tools
        VIMTDDMockScreen *mockScreen = [VIMTDDMockScreen new];
        mockScreen.mockFPS = 144;
        // A title bar asks AppKit for the display gamut, which a synthetic NSScreen cannot supply.
        VIMTDDRefreshWindow *rwin = [[VIMTDDRefreshWindow alloc] initWithContentRect:NSMakeRect(0, 0, 800, 600)
                                                                           styleMask:NSWindowStyleMaskBorderless
                                                                             backing:NSBackingStoreBuffered defer:NO];
        rwin.mockScreen = mockScreen;
        rwin.mockKey = YES;

        VIMMetalView *hzView = [[VIMMetalView alloc] initWithFrame:NSMakeRect(0, 0, 800, 600)];
        rwin.contentView = hzView;

        VIMTDDMockMachine *hzMachine = [VIMTDDMockMachine new];
        hzMachine.guest = @"win11";
        hzMachine.windowsGuest = YES;
        hzMachine.configuration = @{@"Identifier": @"tdd-hz-win11", @"DisplayRefreshRate": @"auto"};
        hzMachine.editableConfiguration = hzMachine.configuration;

        VIMSession *hzSession = [[VIMSession alloc] initWithWindow:rwin];
        rwin.windowController = hzSession;
        VIMTDDMockTask *hzTask = [VIMTDDMockTask new];
        hzTask.running = YES;
        [hzSession setValue:hzMachine forKey:@"machine"];
        [hzSession setValue:hzTask forKey:@"task"];
        [hzSession setValue:hzView forKey:@"displayView"];
        [hzSession setValue:tools forKey:@"vmwareTools"];

        // Register NSWindowDidChangeScreenNotification observer just as launch: does
        __weak VIMSession *weakHzSession = hzSession;
        id winScreenObs = [NSNotificationCenter.defaultCenter addObserverForName:NSWindowDidChangeScreenNotification
                                                                          object:rwin
                                                                           queue:NSOperationQueue.mainQueue
                                                                      usingBlock:^(NSNotification *note) {
            (void)note;
            [weakHzSession syncWindowsRefreshRate];
        }];

        // Initial 144 Hz sync
        [hzSession syncWindowsRefreshRate];
        CHECK(hzView.autoRefreshRate == YES, "Auto DisplayRefreshRate must set displayView.autoRefreshRate = YES");
        CHECK(hzView.targetRefreshRateHz == 144, "Initial 144 Hz screen must set targetRefreshRateHz=144, got %lu", (unsigned long)hzView.targetRefreshRateHz);
        CHECK([hzView currentHostRefreshHz] == 144, "currentHostRefreshHz must be 144, got %u", [hzView currentHostRefreshHz]);
        CHECK(tools.hostRefreshHz == 144, "vmwareTools.hostRefreshHz must be 144, got %u", tools.hostRefreshHz);
        CHECK([[hzSession valueForKey:@"lastRequestedRefreshMHz"] unsignedIntValue] == 144000u,
              "lastRequestedRefreshMHz must be 144000");

        // Drain the 144 Hz STATE_SYNC before transitioning to 75 Hz
        BOOL saw144Sync = NO;
        for (int tries = 0; tries < 5; tries++) {
            VimVmportHostState sync144 = {0};
            if (!ReadNextStateSync(fd, &sync144)) break;
            if (sync144.host_refresh_hz == 144) {
                saw144Sync = YES;
                break;
            }
        }
        CHECK(saw144Sync, "Initial 144 Hz sync must deliver host_refresh_hz == 144 to guest");

        // Transition 1: 144 Hz -> 75 Hz via NSWindowDidChangeScreenNotification
        mockScreen.mockFPS = 75;
        [NSNotificationCenter.defaultCenter postNotificationName:NSWindowDidChangeScreenNotification object:rwin];
        [NSRunLoop.mainRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];

        CHECK(hzView.targetRefreshRateHz == 75,
              "144 Hz -> 75 Hz transition must update targetRefreshRateHz to 75 (not ratcheted), got %lu",
              (unsigned long)hzView.targetRefreshRateHz);
        CHECK([hzView currentHostRefreshHz] == 75,
              "currentHostRefreshHz after 144->75 must be 75, got %u", [hzView currentHostRefreshHz]);
        CHECK(tools.hostRefreshHz == 75, "vmwareTools.hostRefreshHz must update to 75, got %u", tools.hostRefreshHz);
        [hzSession installInputHandler];
        VIMInputCoalescer *motion = [hzSession valueForKey:@"inputCoalescer"];
        CHECK(motion.minDispatchInterval == 0.004, "75 Hz must allow 250 Hz motion dispatch");
        CHECK([[hzSession valueForKey:@"lastRequestedRefreshMHz"] unsignedIntValue] == 75000u,
              "lastRequestedRefreshMHz must update to 75000");

        // Verify guest received STATE_SYNC with host_refresh_hz == 75 AND non-zero hz_nudge for 1920x1080
        BOOL saw75Nudge = NO;
        for (int tries = 0; tries < 5; tries++) {
            VimVmportHostState sync75 = {0};
            if (!ReadNextStateSync(fd, &sync75)) break;
            if (sync75.host_refresh_hz == 75 && sync75.hz_nudge_w != 0 && sync75.hz_nudge_h == 1080) {
                saw75Nudge = YES;
                break;
            }
        }
        CHECK(saw75Nudge, "144 Hz -> 75 Hz must send STATE_SYNC(75 Hz) and triggerHzSyncOnQueue nudge for 1920x1080");

        // Transition 2: 75 Hz -> 120 Hz via NSWindowDidChangeScreenNotification
        mockScreen.mockFPS = 120;
        [NSNotificationCenter.defaultCenter postNotificationName:NSWindowDidChangeScreenNotification object:rwin];
        [NSRunLoop.mainRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];

        CHECK(hzView.targetRefreshRateHz == 120,
              "75 Hz -> 120 Hz transition must update targetRefreshRateHz to 120 (never locked at 75), got %lu",
              (unsigned long)hzView.targetRefreshRateHz);
        CHECK([hzView currentHostRefreshHz] == 120,
              "currentHostRefreshHz after 75->120 must be 120, got %u", [hzView currentHostRefreshHz]);
        CHECK(tools.hostRefreshHz == 120, "vmwareTools.hostRefreshHz must update to 120, got %u", tools.hostRefreshHz);
        CHECK(motion.minDispatchInterval == 0.004, "Switching screens must preserve the 4 ms motion interval");
        CHECK([[hzSession valueForKey:@"lastRequestedRefreshMHz"] unsignedIntValue] == 120000u,
              "lastRequestedRefreshMHz must update to 120000");

        BOOL saw120Nudge = NO;
        for (int tries = 0; tries < 5; tries++) {
            VimVmportHostState sync120 = {0};
            if (!ReadNextStateSync(fd, &sync120)) break;
            if (sync120.host_refresh_hz == 120 && sync120.hz_nudge_w != 0 && sync120.hz_nudge_h == 1080) {
                saw120Nudge = YES;
                break;
            }
        }
        CHECK(saw120Nudge, "75 Hz -> 120 Hz must send STATE_SYNC(120 Hz) and triggerHzSyncOnQueue nudge for 1920x1080");

        // Transition 3 & 4: 120 Hz -> 60 Hz -> 144 Hz, plus guestScreenSize 1920x1080 -> 0x0 -> 1920x1080
        NSInteger seqTail[] = {60, 144};
        for (int idx = 0; idx < 2; idx++) {
            NSInteger target = seqTail[idx];
            mockScreen.mockFPS = target;
            [NSNotificationCenter.defaultCenter postNotificationName:NSWindowDidChangeScreenNotification object:rwin];
            [NSRunLoop.mainRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];
            CHECK(hzView.targetRefreshRateHz == (NSUInteger)target && [hzView currentHostRefreshHz] == (uint32_t)target &&
                  tools.hostRefreshHz == (uint32_t)target,
                  "Refresh sequence step %ld Hz failed (target=%lu eff=%u tools=%u)",
                  (long)target, (unsigned long)hzView.targetRefreshRateHz, [hzView currentHostRefreshHz], tools.hostRefreshHz);
            BOOL sawNudge = NO;
            for (int tries = 0; tries < 5; tries++) {
                VimVmportHostState sn = {0};
                if (!ReadNextStateSync(fd, &sn)) break;
                if (sn.host_refresh_hz == (uint32_t)target && sn.hz_nudge_w != 0 && sn.hz_nudge_h == 1080) {
                    sawNudge = YES;
                    break;
                }
            }
            CHECK(sawNudge, "Transition to %ld Hz must send STATE_SYNC(%ld Hz) and hz_nudge", (long)target, (long)target);
        }

        // guestScreenSize 1920x1080 -> 0x0 via VIM_VMPORT_RESET, then sync 75 Hz without nudge
        VimVmportMsgHeader rstHdr = { .magic = VIM_VMPORT_MAGIC, .op = VIM_VMPORT_RESET, .seq = 0, .payload_len = 0 };
        CHECK(WriteFullBytes(fd, &rstHdr, sizeof(rstHdr)), "Send VIM_VMPORT_RESET");
        NSDate *rstDeadline = [NSDate dateWithTimeIntervalSinceNow:2.0];
        while (tools.guestScreenSize.width > 0 && rstDeadline.timeIntervalSinceNow > 0) {
            [NSRunLoop.mainRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.01]];
        }
        CHECK(tools.guestScreenSize.width == 0 && tools.guestScreenSize.height == 0,
              "VIM_VMPORT_RESET must reset guestScreenSize to 0x0");
        ReadNextStateSync(fd, &st); // drain reset STATE_SYNC
        mockScreen.mockFPS = 75;
        [NSNotificationCenter.defaultCenter postNotificationName:NSWindowDidChangeScreenNotification object:rwin];
        [NSRunLoop.mainRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];
        VimVmportHostState syncZero = {0};
        CHECK(ReadNextStateSync(fd, &syncZero) && syncZero.host_refresh_hz == 75 && syncZero.hz_nudge_w == 0,
              "0x0 guestScreenSize at 75 Hz must send STATE_SYNC(75) with hz_nudge_w=0 (got hz=%u nudge=%u)",
              syncZero.host_refresh_hz, syncZero.hz_nudge_w);

        // Also check VIMSession.m explicitly subscribes to NSWindowDidChangeScreenNotification
        sessionSource = [NSString stringWithContentsOfFile:@"Source/VirtualIntelMac/VIMSession.m"
                                                  encoding:NSUTF8StringEncoding error:nil];
        CHECK([sessionSource containsString:@"NSWindowDidChangeScreenNotification"],
              "VIMSession.m must subscribe to NSWindowDidChangeScreenNotification");

        [NSNotificationCenter.defaultCenter removeObserver:winScreenObs];
        close(fd);
        [tools stop];
        rwin.contentView = nil;
        [rwin orderOut:nil];
    }

    // --- A3: High-Polling-Rate Mouse Drag Coalescing, Accumulation, Strict Flush Ordering & Cursor Caching ---
    {
        __block NSTimeInterval mockNow = 100.0;
        NSMutableArray<NSArray<NSDictionary *> *> *batches = [NSMutableArray array];
        NSMutableArray<void (^)(void)> *pendingDone = [NSMutableArray array];

        VIMInputCoalescer *coalescer = [VIMInputCoalescer new];
        coalescer.clockProvider = ^NSTimeInterval { return mockNow; };
        coalescer.dispatchHandler = ^(NSArray<NSDictionary *> *evBatch, void (^done)(void)) {
            [batches addObject:evBatch];
            [pendingDone addObject:[done copy]];
        };

        // 1) Pure abs moves coalesce cleanly while in-flight / within interval
        [coalescer enqueueEvents:@[
            @{@"type": @"abs", @"data": @{@"axis": @"x", @"value": @100}},
            @{@"type": @"abs", @"data": @{@"axis": @"y", @"value": @200}},
        ]];
        CHECK(batches.count == 1 && coalescer.inFlightCount == 1,
              "First abs move must dispatch immediately (batches=%lu inFlight=%lu)",
              (unsigned long)batches.count, (unsigned long)coalescer.inFlightCount);

        for (int i = 1; i <= 100; i++) {
            mockNow += 0.0005; // 2000 Hz polling rate
            [coalescer enqueueEvents:@[
                @{@"type": @"abs", @"data": @{@"axis": @"x", @"value": @(100 + i)}},
                @{@"type": @"abs", @"data": @{@"axis": @"y", @"value": @(200 + i * 2)}},
            ]];
        }
        CHECK(batches.count == 1 && coalescer.hasPendingPointerMove,
              "100 high-frequency abs moves while in-flight must coalesce into 1 pending move (batches=%lu)",
              (unsigned long)batches.count);

        // Complete in-flight request after interval elapsed -> flushes latest (200, 400)
        mockNow += 0.020;
        void (^done1)(void) = pendingDone.firstObject;
        [pendingDone removeObjectAtIndex:0];
        done1();
        CHECK(batches.count == 2, "Completing in-flight must flush coalesced abs move (batches=%lu)", (unsigned long)batches.count);
        CHECK([batches[1][0][@"data"][@"value"] isEqual:@200] && [batches[1][1][@"data"][@"value"] isEqual:@400],
              "Coalesced abs move must contain latest coordinates (200, 400), got %@", batches[1]);

        // Complete second batch
        void (^done2)(void) = pendingDone.firstObject;
        [pendingDone removeObjectAtIndex:0];
        done2();
        CHECK(coalescer.inFlightCount == 0 && !coalescer.hasPendingPointerMove, "Coalescer idle after drain");

        // With immediate QMP replies, a 1 kHz stream still sends only the
        // latest position every 4 ms. Use a small offset at the boundary
        // to avoid cancellation when subtracting the mock timestamps.
        [batches removeAllObjects];
        NSTimeInterval start = mockNow + 0.020;
        for (int i = 0; i <= 8; i++) {
            mockNow = start + i * 0.001001;
            [coalescer enqueueEvents:@[@{@"type": @"abs", @"data": @{@"axis": @"x", @"value": @(i)}}]];
            CHECK(batches.count == 1 + i / 4 && [batches.lastObject[0][@"data"][@"value"] isEqual:@(i - i % 4)],
                  "Unexpected motion dispatch at sample %d", i);
            if (pendingDone.count) {
                pendingDone.firstObject();
                [pendingDone removeAllObjects];
            }
        }

        // 2) Pure rel moves accumulate dx/dy without loss
        [batches removeAllObjects];
        [pendingDone removeAllObjects];
        mockNow += 0.020;
        [coalescer enqueueEvents:@[
            @{@"type": @"rel", @"data": @{@"axis": @"x", @"value": @5}},
            @{@"type": @"rel", @"data": @{@"axis": @"y", @"value": @-3}},
        ]];
        CHECK(batches.count == 1 && coalescer.inFlightCount == 1, "First rel move dispatches immediately");
        for (int i = 0; i < 50; i++) {
            mockNow += 0.0005;
            [coalescer enqueueEvents:@[
                @{@"type": @"rel", @"data": @{@"axis": @"x", @"value": @2}},
                @{@"type": @"rel", @"data": @{@"axis": @"y", @"value": @1}},
            ]];
        }
        CHECK(batches.count == 1 && coalescer.hasPendingPointerMove,
              "50 rapid rel moves must coalesce/accumulate while in-flight");
        mockNow += 0.020;
        void (^relDone1)(void) = pendingDone.firstObject;
        [pendingDone removeObjectAtIndex:0];
        relDone1();
        CHECK(batches.count == 2, "Rel accumulation must flush on completion");
        CHECK([batches[1][0][@"data"][@"value"] isEqual:@100] && [batches[1][1][@"data"][@"value"] isEqual:@50],
              "Accumulated rel dx/dy must be lossless (100, 50), got %@", batches[1]);
        pendingDone.firstObject();
        [pendingDone removeAllObjects];

        // 3) Arrival of btn / key / wheel strictly flushes pending pointer moves BEFORE the discrete event
        [batches removeAllObjects];
        mockNow += 0.020;
        // Start an in-flight batch
        [coalescer enqueueEvents:@[
            @{@"type": @"abs", @"data": @{@"axis": @"x", @"value": @10}},
            @{@"type": @"abs", @"data": @{@"axis": @"y", @"value": @10}},
        ]];
        CHECK(batches.count == 1 && coalescer.inFlightCount == 1, "Initial abs in-flight");

        // Coalesce while in-flight, then send btn
        [coalescer enqueueEvents:@[
            @{@"type": @"abs", @"data": @{@"axis": @"x", @"value": @500}},
            @{@"type": @"abs", @"data": @{@"axis": @"y", @"value": @600}},
        ]];
        [coalescer enqueueEvents:@[
            @{@"type": @"abs", @"data": @{@"axis": @"x", @"value": @777}},
            @{@"type": @"abs", @"data": @{@"axis": @"y", @"value": @888}},
        ]];
        [coalescer enqueueEvents:@[@{@"type": @"btn", @"data": @{@"button": @"left", @"down": @YES}}]];
        CHECK(batches.count == 2 && !coalescer.hasPendingPointerMove,
              "btn event must immediately flush pending pointer position before btn");
        CHECK(batches[1].count == 3 &&
              [batches[1][0][@"type"] isEqual:@"abs"] && [batches[1][0][@"data"][@"value"] isEqual:@777] &&
              [batches[1][1][@"type"] isEqual:@"abs"] && [batches[1][1][@"data"][@"value"] isEqual:@888] &&
              [batches[1][2][@"type"] isEqual:@"btn"] && [batches[1][2][@"data"][@"button"] isEqual:@"left"],
              "Flushed abs(777,888) must strictly precede btn(left), got %@", batches[1]);

        // Coalesce pending abs, then send key
        [coalescer enqueueEvents:@[
            @{@"type": @"abs", @"data": @{@"axis": @"x", @"value": @111}},
            @{@"type": @"abs", @"data": @{@"axis": @"y", @"value": @222}},
        ]];
        [coalescer enqueueEvents:@[@{@"type": @"key", @"data": @{@"down": @YES, @"key": @{@"type": @"qcode", @"data": @"a"}}}]];
        CHECK(batches.count == 3 &&
              [batches[2][0][@"data"][@"value"] isEqual:@111] &&
              [batches[2][1][@"data"][@"value"] isEqual:@222] &&
              [batches[2][2][@"type"] isEqual:@"key"],
              "Flushed abs(111,222) must strictly precede key event, got %@", batches[2]);

        // Coalesce pending abs, then send wheel
        [coalescer enqueueEvents:@[
            @{@"type": @"abs", @"data": @{@"axis": @"x", @"value": @333}},
            @{@"type": @"abs", @"data": @{@"axis": @"y", @"value": @444}},
        ]];
        [coalescer enqueueEvents:@[@{@"type": @"btn", @"data": @{@"button": @"wheel-down", @"down": @YES}}]];
        CHECK(batches.count == 4 &&
              [batches[3][0][@"data"][@"value"] isEqual:@333] &&
              [batches[3][1][@"data"][@"value"] isEqual:@444] &&
              [batches[3][2][@"data"][@"button"] isEqual:@"wheel-down"],
              "Flushed abs(333,444) must strictly precede wheel event, got %@", batches[3]);

        // 3b) VIMInputCoalescer enforces main-thread affinity
        __block NSInteger bgCaught = 0;
        dispatch_semaphore_t bgSem = dispatch_semaphore_create(0);
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            @try { (void)coalescer.hasPendingPointerMove; } @catch (NSException *ex) {
                if ([ex.name isEqualToString:NSInternalInconsistencyException]) bgCaught++;
            }
            @try { [coalescer enqueueEvents:@[]]; } @catch (NSException *ex) {
                if ([ex.name isEqualToString:NSInternalInconsistencyException]) bgCaught++;
            }
            @try { [coalescer flushNow]; } @catch (NSException *ex) {
                if ([ex.name isEqualToString:NSInternalInconsistencyException]) bgCaught++;
            }
            @try { [coalescer reset]; } @catch (NSException *ex) {
                if ([ex.name isEqualToString:NSInternalInconsistencyException]) bgCaught++;
            }
            dispatch_semaphore_signal(bgSem);
        });
        dispatch_semaphore_wait(bgSem, DISPATCH_TIME_FOREVER);
        CHECK(bgCaught == 4, "VIMInputCoalescer must assert main thread across all 4 entrypoints (caught=%ld)", (long)bgCaught);

        // 4) VIMMetalView avoids redundant NSCursor resets during high-frequency drag
        VIMTDDKeyWindow *dwin = [[VIMTDDKeyWindow alloc] initWithContentRect:NSMakeRect(0, 0, 200, 200)
                                                                   styleMask:NSWindowStyleMaskTitled
                                                                     backing:NSBackingStoreBuffered defer:NO];
        VIMTDDActiveMetalView *dview = [[VIMTDDActiveMetalView alloc] initWithFrame:NSMakeRect(0, 0, 200, 200)];
        CALayer *presLayer = [dview valueForKey:@"presentationLayer"];
        presLayer.frame = CGRectMake(0, 0, 200, 200);
        dwin.contentView = dview;
        [dwin makeFirstResponder:dview];
        NSMutableArray *dragEmits = [NSMutableArray array];
        dview.inputHandler = ^(NSArray *b) { [dragEmits addObjectsFromArray:b]; };
        [dview captureInput];

        VIMTDDMouseEvent *me = [VIMTDDMouseEvent new];
        me.mockWindow = dwin;
        me.mockType = NSEventTypeMouseMoved;
        me.mockLocation = NSMakePoint(50, 50);
        [dview mouseMoved:me];
        NSUInteger setsAfterFirstMove = dview.cursorSetCount;

        [dragEmits removeAllObjects];
        for (int i = 0; i < 200; i++) {
            me.mockType = NSEventTypeLeftMouseDragged;
            me.mockLocation = NSMakePoint(50 + (i * 0.25), 50 + (i * 0.25));
            [dview mouseDragged:me];
        }
        CHECK(dragEmits.count == 400, "All 200 drag events must emit (400 axis entries), got %lu", (unsigned long)dragEmits.count);
        CHECK(dview.cursorSetCount == setsAfterFirstMove,
              "High-frequency mouseDragged inside guest must NOT perform redundant NSCursor resets (before=%lu after=%lu)",
              (unsigned long)setsAfterFirstMove, (unsigned long)dview.cursorSetCount);

        dwin.contentView = nil;

        // 5) 10,000-event interleaved stress burst (abs + rel + btn + key + wheel + flushNow)
        {
            __block NSTimeInterval stressNow = 200.0;
            NSMutableArray<NSDictionary *> *emitted = [NSMutableArray array];
            NSMutableArray<void (^)(void)> *stressDone = [NSMutableArray array];
            VIMInputCoalescer *sc = [VIMInputCoalescer new];
            sc.clockProvider = ^NSTimeInterval { return stressNow; };
            sc.dispatchHandler = ^(NSArray<NSDictionary *> *evBatch, void (^done)(void)) {
                [emitted addObjectsFromArray:evBatch];
                [stressDone addObject:[done copy]];
            };

            int64_t expectedRelX = 0, expectedRelY = 0;
            int64_t lastAbsX = -1, lastAbsY = -1;
            BOOL haveAbs = NO;
            NSUInteger discreteSent = 0;
            for (int i = 0; i < 10000; i++) {
                stressNow += (i % 20 == 0) ? 0.010 : 0.0004;
                int kind = i % 11;
                if (kind < 4) {
                    lastAbsX = (i * 37) % 32768;
                    lastAbsY = (i * 53) % 32768;
                    haveAbs = YES;
                    [sc enqueueEvents:@[
                        @{@"type": @"abs", @"data": @{@"axis": @"x", @"value": @(lastAbsX)}},
                        @{@"type": @"abs", @"data": @{@"axis": @"y", @"value": @(lastAbsY)}},
                    ]];
                } else if (kind < 8) {
                    int64_t dx = (i % 2 == 0) ? ((i % 7) + 1) : -((i % 5) + 1);
                    int64_t dy = (i % 3 == 0) ? -2 : 3;
                    expectedRelX += dx;
                    expectedRelY += dy;
                    [sc enqueueEvents:@[
                        @{@"type": @"rel", @"data": @{@"axis": @"x", @"value": @(dx)}},
                        @{@"type": @"rel", @"data": @{@"axis": @"y", @"value": @(dy)}},
                    ]];
                } else if (kind == 8) {
                    BOOL down = ((i / 11) % 2 == 0);
                    [sc enqueueEvents:@[@{@"type": @"btn", @"data": @{@"button": @"left", @"down": @(down)}}]];
                    discreteSent++;
                    if (haveAbs && emitted.count > 0) {
                        int64_t seenX = -1, seenY = -1;
                        for (NSInteger j = (NSInteger)emitted.count - 2; j >= 0; j--) {
                            NSDictionary *cev = emitted[(NSUInteger)j];
                            if ([cev[@"type"] isEqual:@"abs"]) {
                                if (seenX < 0 && [cev[@"data"][@"axis"] isEqual:@"x"]) seenX = [cev[@"data"][@"value"] longLongValue];
                                if (seenY < 0 && [cev[@"data"][@"axis"] isEqual:@"y"]) seenY = [cev[@"data"][@"value"] longLongValue];
                                if (seenX >= 0 && seenY >= 0) break;
                            }
                        }
                        CHECK(seenX == lastAbsX && seenY == lastAbsY,
                              "Stress pre-btn abs mismatch at %d: (%lld,%lld) != (%lld,%lld)",
                              i, seenX, seenY, lastAbsX, lastAbsY);
                    }
                } else if (kind == 9) {
                    [sc enqueueEvents:@[@{@"type": @"key", @"data": @{@"down": @YES, @"key": @{@"type": @"qcode", @"data": @"a"}}}]];
                    discreteSent++;
                } else {
                    [sc enqueueEvents:@[@{@"type": @"btn", @"data": @{@"button": @"wheel-down", @"down": @YES}}]];
                    discreteSent++;
                }
                if (i % 5 == 0 && stressDone.count > 0) {
                    void (^d)(void) = stressDone.firstObject;
                    [stressDone removeObjectAtIndex:0];
                    d();
                }
            }
            [sc flushNow];
            stressNow += 0.050;
            while (stressDone.count > 0) {
                void (^d)(void) = stressDone.firstObject;
                [stressDone removeObjectAtIndex:0];
                d();
            }
            [NSRunLoop.mainRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.01]];
            int64_t gotRelX = 0, gotRelY = 0;
            NSUInteger gotDiscrete = 0;
            for (NSDictionary *cev in emitted) {
                if ([cev[@"type"] isEqual:@"rel"]) {
                    if ([cev[@"data"][@"axis"] isEqual:@"x"]) gotRelX += [cev[@"data"][@"value"] longLongValue];
                    else gotRelY += [cev[@"data"][@"value"] longLongValue];
                } else if (![cev[@"type"] isEqual:@"abs"]) {
                    gotDiscrete++;
                }
            }
            CHECK(gotRelX == expectedRelX && gotRelY == expectedRelY,
                  "10k coalescer stress dropped rel delta: got (%lld,%lld) expected (%lld,%lld)",
                  gotRelX, gotRelY, expectedRelX, expectedRelY);
            CHECK(gotDiscrete == discreteSent && sc.inFlightCount == 0 && !sc.hasPendingPointerMove &&
                  [sc valueForKey:@"flushTimer"] == nil,
                  "10k coalescer stress dangling state after flush+drain");
        }
    }

    // ========================================================================
    // XP x64 Compatibility Tests:
    //  1) QEMU USB bus=usb.0 + ICH9 EHCI/UHCI + USB2 flags for winxp
    //  2) VIMExtractUserFromVixPropertiesReply excludes "host", "tools", "system"
    //  3) VIMXPMaximumMemoryMiB (<= 30 GiB) & winxp +invtsc CPU flag
    //  4) Performance Monitor stopped GPU badge shows VMware SVGA II (vgpu9)
    // ========================================================================
    {
        NSArray<NSString *> *xpUSB = [VIMSession windowsUSBArgumentsForGuest:@"winxp"];
        NSString *joinedXP = [xpUSB componentsJoinedByString:@" "];
        CHECK([joinedXP containsString:@"ich9-usb-ehci1,id=usb"] &&
              [joinedXP containsString:@"ich9-usb-uhci1,masterbus=usb.0"] &&
              [joinedXP containsString:@"bus=usb.0,port=1"] &&
              [joinedXP containsString:@"bus=usb.0,port=2"] &&
              ![joinedXP containsString:@"piix3-usb-uhci"] &&
              ![joinedXP containsString:@"uhci.0"],
              "winxp QEMU USB args must provision ICH9 EHCI+UHCI bus=usb.0 instead of uhci.0, got: %@", joinedXP);
        CHECK([VIMSession windowsGuestUsesUSB2Storage:@"winxp"] == YES &&
              [VIMSession windowsGuestUsesUSB2Only:@"winxp"] == YES,
              "winxp must enable useUSB2Storage and useUSB2Only for EHCI usb-redir");
        CHECK([VIMSession windowsGuestUsesUSB2Only:@"win11"] == NO &&
              [[[VIMSession windowsUSBArgumentsForGuest:@"win11"] componentsJoinedByString:@" "] containsString:@"bus=xhci.0"],
              "win11 must remain on xhci.0");

        // VIMExtractUserFromVixPropertiesReply: skip "host" (\\vmware-host\Shared Folders), "tools", "system"
        static const char rawVixBuf[] =
            "\\\\vmware-host\\Shared Folders\\Work\0"
            "C:\\WINDOWS\\TEMP\\vmware-system\\foo\0"
            "C:\\WINDOWS\\TEMP\\vmware-tools\\bar\0"
            "C:\\DOCUME~1\\AdminXP64\\LOCALS~1\\Temp\\vmware-AdminXP64\0";
        NSData *rawVixData = [NSData dataWithBytes:rawVixBuf length:sizeof(rawVixBuf) - 1];
        NSString *b64 = [rawVixData base64EncodedStringWithOptions:0];
        NSData *reply = [[NSString stringWithFormat:@"OK 0 0 %@", b64] dataUsingEncoding:NSUTF8StringEncoding];
        NSString *extractedUser = VIMExtractUserFromVixPropertiesReply(reply);
        CHECK([extractedUser isEqualToString:@"AdminXP64"],
              "VIMExtractUserFromVixPropertiesReply must skip host/tools/system and extract AdminXP64, got: %@", extractedUser);

        NSData *hostOnlyData = [@"\\\\vmware-host\\Shared Folders\\share" dataUsingEncoding:NSUTF8StringEncoding];
        NSData *hostOnlyReply = [[NSString stringWithFormat:@"OK 0 0 %@", [hostOnlyData base64EncodedStringWithOptions:0]] dataUsingEncoding:NSUTF8StringEncoding];
        CHECK(VIMExtractUserFromVixPropertiesReply(hostOnlyReply) == nil,
              "VIMExtractUserFromVixPropertiesReply must NEVER return 'host' from \\\\vmware-host\\Shared Folders");

        // XP memory cap <= 30 GiB (30720 MiB) & winxp CPU +invtsc
        CHECK(VIMXPMaximumMemoryMiB == 30 * 1024,
              "VIMXPMaximumMemoryMiB must allow up to 30 GiB (30720 MiB) for XP x64, got %lu",
              (unsigned long)VIMXPMaximumMemoryMiB);
        NSUInteger hostCap = VIMMaximumMemoryMiB(@{@"Guest": @"win11"}, YES);
        NSUInteger xpMaxMiB = VIMMaximumMemoryMiB(@{@"Guest": @"winxp"}, YES);
        CHECK(xpMaxMiB == MIN(VIMXPMaximumMemoryMiB, hostCap) && xpMaxMiB <= 30720,
              "VIMMaximumMemoryMiB for winxp must match MIN(30720, hostCap=%lu), got %lu",
              (unsigned long)hostCap, (unsigned long)xpMaxMiB);
        NSString *xpCPU = VIMEmulatedCPUModel(@"winxp", YES);
        CHECK([xpCPU containsString:@"+invtsc"] && [xpCPU containsString:@"-x2apic"],
              "winxp CPU flags must include +invtsc while preserving -x2apic: %@", xpCPU);

        // Perf Monitor GPU label for stopped winxp VM
        NSString *xpTmp = [NSTemporaryDirectory() stringByAppendingPathComponent:
                           [NSString stringWithFormat:@"vim-xp64-perf-%@.vimmac", NSUUID.UUID.UUIDString]];
        [NSFileManager.defaultManager createDirectoryAtPath:xpTmp withIntermediateDirectories:YES attributes:nil error:nil];
        VIMTDDMockMachine *xpMachine = [VIMTDDMockMachine new];
        xpMachine.URL = [NSURL fileURLWithPath:xpTmp];
        xpMachine.name = @"XP64";
        xpMachine.guest = @"winxp";
        xpMachine.windowsGuest = YES;
        xpMachine.configuration = @{@"Identifier": @"tdd-xp64", @"Name": @"XP64", @"Guest": @"winxp", @"CPUCount": @4, @"MemoryMiB": @4096};
        xpMachine.editableConfiguration = xpMachine.configuration;
        VIMPerformanceMonitorController *perfXP = [[VIMPerformanceMonitorController alloc] initWithMachine:(VIMMachine *)xpMachine dataSource:nil];
        [perfXP window];
        ((void (*)(id, SEL))objc_msgSend)(perfXP, sel_registerName("sampleNow"));
        NSTextField *kpiPowerSub = [perfXP valueForKey:@"kpiPowerSub"];
        CHECK([kpiPowerSub.stringValue isEqualToString:@"VMware SVGA II (vgpu9)"],
              "Stopped XP VM PerfMon GPU label must show 'VMware SVGA II (vgpu9)', got: %@", kpiPowerSub.stringValue);
        [perfXP stopMonitoring];
        [perfXP close];
        [NSFileManager.defaultManager removeItemAtPath:xpTmp error:nil];
    }

    if (gFailures > 0) {
        fprintf(stderr, "TOTAL FAILURES: %d\n", gFailures);
        return 1;
    }
    puts("PASS: Settings displays valid queued groups, flags invalid groups and retains machine identity");
    puts("PASS: Items 3, 5, A1 (Pause/Resume), A2 (Bidirectional Refresh Rate), A3 (Input Coalescing & Cursor Caching)");
    return 0;
}}
