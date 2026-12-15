#import <Cocoa/Cocoa.h>
#import <objc/message.h>
#import <sys/socket.h>
#import <sys/un.h>
#import <unistd.h>
#import "VIMMetalView.h"
#import "VIMDisplayConnection.h"
#import "VIMSession.h"
#import "VIMMachine.h"
#import "../probes/windows-sharing-fixture.h"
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
@property BOOL preMetalGuest;
@end
@implementation VIMTDDMockMachine
@end

@interface VIMTDDMockTask : NSObject
@property(getter=isRunning) BOOL running;
@end
@implementation VIMTDDMockTask
@end

@interface VIMTDDMockControl : NSObject
@property(strong) NSMutableArray<NSDictionary *> *commands;
@property(strong) NSArray *mockMice;
@end
@implementation VIMTDDMockControl
- (instancetype)init {
    if ((self = [super init])) _commands = [NSMutableArray array];
    return self;
}
- (void)execute:(NSString *)command arguments:(NSDictionary *)arguments completion:(void (^)(id, NSError *))completion {
    [self.commands addObject:@{@"command": command ?: @"", @"arguments": arguments ?: @{}}];
    if ([command isEqual:@"query-mice"] && self.mockMice) {
        if (completion) completion(self.mockMice, nil);
        return;
    }
    if (completion) completion(@{}, nil);
}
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

@interface VIMSession (TDDPrivate)
- (void)undo:(nullable id)sender;
- (void)cut:(nullable id)sender;
- (void)copy:(nullable id)sender;
- (void)paste:(nullable id)sender;
- (void)selectAll:(nullable id)sender;
- (void)sendForceQuitKey:(nullable id)sender;
@end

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

    if (gFailures > 0) {
        fprintf(stderr, "TOTAL FAILURES: %d\n", gFailures);
        return 1;
    }
    puts("PASS: Settings displays valid queued groups, flags invalid groups and retains machine identity");
    puts("PASS: Items 3 & 5 UX/USB/RelativeMouse (scroll, Ctrl shortcuts, UHCI companions, CURSOR_STATE x/y, relative mouse & pointer selection)");
    return 0;
}}
