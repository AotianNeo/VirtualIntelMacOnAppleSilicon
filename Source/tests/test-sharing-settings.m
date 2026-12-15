// Run with test-appkit-tdd-ux.sh --sharing-regression. Exercise the real AppKit
// handlers and persistence path using disposable machines and a private clipboard.
#import <Cocoa/Cocoa.h>
#import <objc/runtime.h>
#import "VIMAlerts.h"
#import "VIMHostUSB.h"
#import "VIMMenuController.h"
#import "../probes/windows-sharing-fixture.h"

// Compile the private functions here so the trace uses the real rules.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wmisleading-indentation"
#import "../VirtualIntelMac/VIMNetworkDefaults.m"
static NSMutableArray<NSString *> *checkedRules;
#define VIM_TRACE_RULE(key) [checkedRules addObject:(key)]
#import "../VirtualIntelMac/VIMMachine.m"
#undef VIM_TRACE_RULE
#pragma clang diagnostic pop

typedef struct {
    unsigned consistency, writes, portLookups, folders;
} RuleTrace;
static _Thread_local RuleTrace *activeTrace;

// Clang instrumentation is enabled only on this test translation unit.
__attribute__((no_instrument_function))
void __cyg_profile_func_enter(void *fn, void *caller) {
    if (!activeTrace) return;
    if (fn == (void *)SettingsValid) activeTrace->consistency++;
    if (fn == (void *)ValidSharedFolder) activeTrace->folders++;
    if (fn == (void *)Save) activeTrace->writes++;
    if (fn == (void *)SuggestedPorts) activeTrace->portLookups++;
}
__attribute__((no_instrument_function))
void __cyg_profile_func_exit(void *fn, void *caller) {}

static NSURL *chosenFolder;
static NSMutableArray<NSError *> *alerts;

@interface SharingPicker : NSObject
@property BOOL canChooseDirectories, canChooseFiles, allowsMultipleSelection;
@property(copy) NSString *prompt;
@end
@implementation SharingPicker
- (NSURL *)URL { return chosenFolder; }
- (void)beginSheetModalForWindow:(NSWindow *)window completionHandler:(void (^)(NSModalResponse))reply {
    reply(chosenFolder ? NSModalResponseOK : NSModalResponseCancel);
}
@end

static void CaptureError(NSError *error, NSWindow *window) {
    [alerts addObject:error];
}

#define VIMStartHostUSBNotifications() ((void)0)
#define VIMPresentError CaptureError
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wnullability-completeness"
#pragma clang diagnostic ignored "-Wunused-function"
#pragma clang diagnostic ignored "-Wunused-variable"
#pragma clang diagnostic ignored "-Wnonnull"
#pragma clang diagnostic ignored "-Wmisleading-indentation"
#import "../VirtualIntelMac/VIMSession.m"
#pragma clang diagnostic pop
#undef VIMPresentError
#undef VIMStartHostUSBNotifications

@interface SharingMachine : VIMMachine
@property(copy) NSDictionary *submitted;
@property NSUInteger attempts;
@property unsigned stagedFolders;
@property VIMSettingsResult *result;
@property(copy) NSArray<NSString *> *checkedRules;
@end
@implementation SharingMachine
// Isolate staging rules from subsequent observer reads and publication.
- (BOOL)stageSettings:(NSDictionary *)settings collection:(VIMCollectionEdit)edit
               result:(VIMSettingsResult *)result error:(NSError **)error {
    // Observe the exact builder output before the machine expands any aliases.
    self.submitted = settings;
    VIMCollectionEdit observedEdit = nil;
    if (edit) observedEdit = ^NSDictionary *(NSDictionary *base, NSDictionary *pending, NSError **failure) {
        self.submitted = edit(base, pending, failure);
        return self.submitted;
    };
    unsigned before = activeTrace ? activeTrace->folders : 0;
    checkedRules = [NSMutableArray array];
    @try { return [super stageSettings:settings collection:observedEdit result:result error:error]; }
    @finally {
        if (activeTrace) self.stagedFolders = activeTrace->folders - before;
        self.checkedRules = checkedRules;
        checkedRules = nil;
    }
}
- (VIMSettingsResult *)saveSettings:(NSDictionary *)settings collection:(VIMCollectionEdit)edit {
    self.attempts++;
    self.result = nil;
    self.result = [super saveSettings:settings collection:edit];
    return self.result;
}
@end

// Peerless spy. Keep real HGFS and the real setters. Record every operation,
// including redundant calls which would not emit a state callback.
@interface SharingTools : VIMVMwareToolsController
@property NSMutableArray<NSString *> *calls;
@property NSUInteger callbacks, resolutions;
@property SharingMachine *machine;
@property BOOL rejectFolderOperations;
@end
@implementation SharingTools
- (void)record:(SEL)selector {
    if (!self.calls) return;
    if (self.machine.result.state != VIMSettingsQueued) [self.calls addObject:@"applied before saving"];
    [self.calls addObject:NSStringFromSelector(selector)];
}
- (void)loadConfiguration:(NSDictionary *)config {
    [self record:_cmd];
    [super loadConfiguration:config];
}
- (NSDictionary *)configurationDictionary {
    [self record:_cmd];
    return [super configurationDictionary];
}
- (void)setAutoFitEnabled:(BOOL)value { [self record:_cmd]; [super setAutoFitEnabled:value]; }
- (void)setClipboardSyncEnabled:(BOOL)value { [self record:_cmd]; [super setClipboardSyncEnabled:value]; }
- (void)setSharedFoldersEnabled:(BOOL)value { [self record:_cmd]; [super setSharedFoldersEnabled:value]; }
- (void)setDragAndDropEnabled:(BOOL)value { [self record:_cmd]; [super setDragAndDropEnabled:value]; }
- (BOOL)addSharedFolderNamed:(NSString *)name path:(NSString *)path readOnly:(BOOL)readOnly
               enableSharing:(BOOL)enable error:(NSError **)error {
    [self record:_cmd];
    if (self.rejectFolderOperations) return NO;
    return [super addSharedFolderNamed:name path:path readOnly:readOnly enableSharing:enable error:error];
}
- (BOOL)removeSharedFolderNamed:(NSString *)name {
    [self record:_cmd];
    if (self.rejectFolderOperations) return NO;
    return [super removeSharedFolderNamed:name];
}
- (BOOL)setReadOnly:(BOOL)readOnly forSharedFolderNamed:(NSString *)name {
    [self record:_cmd];
    if (self.rejectFolderOperations) return NO;
    return [super setReadOnly:readOnly forSharedFolderNamed:name];
}
- (void)notifyStateChanged { if (self.calls) self.callbacks++; }
- (void)requestGuestResolution:(CGSize)pixels { self.resolutions++; }
@end

@interface SharingTask : NSObject @end
@implementation SharingTask
- (BOOL)isRunning { return YES; }
@end

@interface SharingSession : VIMSession
@property NSUInteger resizes, refreshes, scaling;
@end
@implementation SharingSession
- (void)scheduleResize { self.resizes++; [super scheduleResize]; }
- (NSSize)windowsRequestedPixelSizeForFactor:(CGFloat)factor { return NSMakeSize(1280, 800); }
- (void)syncWindowsDisplayScalingExplicit:(BOOL)explicitAction forPixelSize:(NSSize)pixels factor:(CGFloat)factor {
    self.scaling++;
}
- (void)refreshSharingToolbarMenu { self.refreshes++; }
@end

// Build View without constructing the unrelated device menus.
@interface VIMMenuController (SharingTest)
@property(readonly) NSMenu *viewMenu;
- (void)refresh;
@end
@interface SharingMenu : VIMMenuController
@property SharingSession *session;
@end
@implementation SharingMenu
- (void)buildGuestMenus:(VIMSession *)session {}
@end

@interface VIMConfigurationWindow : NSWindowController
- (instancetype)initWithMachine:(VIMMachine *)machine;
- (void)render;
@property(copy) NSString *section;
@property NSInteger hardwareIndex;
@property(readonly) VIMMachine *machine;
@property(readonly) NSDictionary *fields;
@property(readonly) NSTextField *feedback;
@end
@interface SharingEditor : VIMConfigurationWindow
@property NSUInteger renders;
@end
@implementation SharingEditor
- (void)render { self.renders++; [super render]; }
@end

static void SendButton(NSButton *button, BOOL toggle) {
    NSCAssert(button.action && button.target, @"Missing Settings button");
    if (toggle) button.state = !button.state;
    [NSApp sendAction:button.action to:button.target from:button];
}

static NSButton *FindButton(NSView *view, SEL action, NSString *name) {
    if ([view isKindOfClass:NSButton.class] && ((NSButton *)view).action == action &&
        (!name || [name isEqual:view.identifier])) return (NSButton *)view;
    for (NSView *child in view.subviews) {
        NSButton *button = FindButton(child, action, name);
        if (button) return button;
    }
    return nil;
}

static NSMenuItem *FindAction(NSMenu *menu, SEL action, NSString *name) {
    for (NSMenuItem *item in menu.itemArray) {
        if (item.action == action && (!name || [name isEqual:item.representedObject[@"Name"]])) return item;
        NSMenuItem *child = FindAction(item.submenu, action, name);
        if (child) return child;
    }
    return nil;
}

static NSString *Keys(NSDictionary *values) {
    return [[values.allKeys sortedArrayUsingSelector:@selector(compare:)]
            componentsJoinedByString:@","] ?: @"";
}

// Exercise the session-scoped diagnostic request and its actual JSON response.
// Omit the value for a query. A nil expectation means an error is required.
static BOOL SendClipboardCommand(SharingSession *session, NSURL *root, id value, NSNumber *expected) {
    session.runtimeDirectory = session.diagnosticDirectory = root.path;
    NSString *requestID = NSUUID.UUID.UUIDString;
    NSMutableDictionary *command = [@{@"Session":root.lastPathComponent, @"RequestID":requestID,
                                      @"Action":@"clipboard"} mutableCopy];
    if (value) command[@"Enabled"] = value;
    NSURL *request = [root URLByAppendingPathComponent:@"Request.json"];
    if (![[NSJSONSerialization dataWithJSONObject:command options:0 error:nil] writeToURL:request atomically:YES]) return NO;
    [session serviceDiagnosticRequest];
    NSData *data = [NSData dataWithContentsOfURL:[root URLByAppendingPathComponent:@"Result.json"]];
    NSDictionary *reply = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
    if (![reply[@"Session"] isEqual:root.lastPathComponent] || ![reply[@"RequestID"] isEqual:requestID]) return NO;
    if (!expected) return [reply[@"Error"] length] && !reply[@"Enabled"];
    return [reply[@"Enabled"] isEqual:expected] && reply[@"Connected"] && reply[@"ExchangeAllowed"] &&
           reply[@"ApplicationActive"] && reply[@"WindowKey"] && reply[@"DisplaySleeping"] &&
           reply[@"Provisioning"] && reply[@"Failure"] && reply[@"Transport"] && !reply[@"Error"];
}

static BOOL CheckUncommittedActions(void) {
    WindowsSharingFixture *fixture = [[WindowsSharingFixture alloc]
        initWithMachineClass:SharingMachine.class legacyOnly:YES locked:YES configure:^(NSMutableDictionary *c) {
            [c removeObjectsForKeys:@[@"ClipboardEnabled", @"DynamicResolutionEnabled", @"SharedFoldersEnabled"]];
        }];
    SharingMachine *machine = (SharingMachine *)fixture.machine;
    SharingSession *session = [[SharingSession alloc] initWithWindow:nil];
    session.machine = machine;
    SharingTools *tools = [[SharingTools alloc] initWithError:nil];
    sessions[SessionKey(machine)] = session;
    session.vmwareTools = tools;
    [tools loadConfiguration:machine.configuration];
    tools.machine = machine;
    tools.calls = [NSMutableArray array];
    alerts = [NSMutableArray array];
    RuleTrace trace = {0};
    __block NSUInteger notifications = 0;
    NSNotificationCenter *center = NSNotificationCenter.defaultCenter;
    id observer = [center addObserverForName:VIMMachineSettingsChanged object:machine queue:nil
                                 usingBlock:^(NSNotification *note) { notifications++; }];
    @try {
        NSDictionary *before = fixture.snapshot;
        activeTrace = &trace;
        BOOL ok = SendClipboardCommand(session, fixture.root, nil, @YES) && !machine.attempts;
        ok &= SendClipboardCommand(session, fixture.root, @YES, @YES);
        for (id invalid in @[@2, @-1, @0.5, @"1", NSNull.null])
            ok &= SendClipboardCommand(session, fixture.root, invalid, nil);
        ok &= !alerts.count;
        int fd = ConfigurationLock(machine.URL, nil);
        NSCAssert(fd >= 0, @"Hold Configuration.lock during a toolbar edit");
        @try { [session toggleVMwareClipboardSync:nil]; }
        @finally { close(fd); }
        ok &= alerts.count == 1 && !trace.writes && !notifications && !tools.calls.count &&
              tools.clipboardSyncEnabled && tools.autoFitEnabled && tools.sharedFoldersEnabled &&
              [fixture.snapshot isEqual:before];
        printf("%s: clipboard query, defaults, no-op, invalid booleans and blocked staging\n", ok ? "PASS" : "FAIL");
        return ok;
    } @finally {
        activeTrace = NULL;
        [center removeObserver:observer];
        [sessions removeObjectForKey:SessionKey(machine)];
        [tools stop];
        [fixture tearDown];
    }
}

static BOOL CheckMacClipboard(void) {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSURL *root = [fm.temporaryDirectory URLByAppendingPathComponent:NSUUID.UUID.UUIDString];
    NSURL *package = [root URLByAppendingPathComponent:@"Mojave.vintelmac"];
    SharingSession *session = [[SharingSession alloc] initWithWindow:nil];
    SharingEditor *editor = nil;
    @try {
        NSCAssert([fm createDirectoryAtURL:[package URLByAppendingPathComponent:@"State"]
               withIntermediateDirectories:YES attributes:nil error:nil], @"Create macOS test package");
        for (NSString *path in @[@"System.qcow2", @"NVRAM.fd"])
            NSCAssert([NSData.data writeToURL:[package URLByAppendingPathComponent:path] atomically:YES],
                      @"Write macOS package stub");
        NSDictionary *config = @{@"FormatVersion":@1, @"Identifier":NSUUID.UUID.UUIDString, @"Guest":@"mojave",
                                 @"CPUCount":@2, @"MemoryMiB":@4096, @"Disk":@"System.qcow2",
                                 @"FirmwareSource":@"application", @"NVRAM":@"NVRAM.fd"};
        NSCAssert([config writeToURL:[package URLByAppendingPathComponent:@"Machine.plist"] atomically:YES],
                  @"Write macOS test configuration");
        SharingMachine *machine = [SharingMachine loadURL:package error:nil];
        NSCAssert(machine && !machine.windowsGuest, @"Load macOS test fixture");
        session.machine = machine;
        sessions[SessionKey(machine)] = session;
        editor = [[SharingEditor alloc] initWithMachine:machine];
        editor.section = @"Sharing";
        editor.hardwareIndex = 2;
        [editor render];
        RuleTrace trace = {0};
        activeTrace = &trace;
        BOOL ok = SendClipboardCommand(session, root, nil, @YES) && !machine.attempts;
        ok &= SendClipboardCommand(session, root, @0, @NO) &&
              [machine.submitted isEqual:@{@"ClipboardEnabled":@NO}] && !session.clipboardSharingEnabled &&
              [editor.fields[@"ClipboardEnabled"] state] == NSControlStateValueOff;
        SendButton(editor.fields[@"ClipboardEnabled"], YES);
        ok &= [machine.submitted isEqual:@{@"ClipboardEnabled":@YES}] && session.clipboardSharingEnabled &&
              !machine.editableConfiguration[@"ClipboardSyncEnabled"] && machine.attempts == 2 &&
              !trace.portLookups && !session.refreshes && !session.resizes;
        printf("%s: macOS clipboard diagnostics and Settings preserve the native bridge\n", ok ? "PASS" : "FAIL");
        return ok;
    } @finally {
        activeTrace = NULL;
        if (session.machine) [sessions removeObjectForKey:SessionKey(session.machine)];
        [editor close];
        [fm removeItemAtURL:root error:nil];
    }
}

typedef enum { Toolbar, Settings, View, Diagnostics } EntryPoint;
static const char *const EntryNames[] = { "toolbar", "settings", "view", "diagnostic" };

// All three Auto-Fit controls use the same persisted value. Force both pending
// timers to fire without sleeping or servicing unrelated main-queue callbacks.
static BOOL CheckRapidAutoFit(SharingSession *session, SharingTools *tools) {
    NSTimer *first = session.resizeTimer;
    if (!first.valid || !NSEqualSizes(session.lastRequestedSize, NSZeroSize)) return NO;
    [session toggleWindowsAutoFit:nil];
    [first fire];
    if (session.dynamicResolutionEnabled || tools.autoFitEnabled || tools.resolutions || session.scaling) return NO;
    [session toggleAutoFitResolution:nil];
    if (!session.resizeTimer.valid || session.resizes != 2) return NO;
    [session.resizeTimer fire];
    return session.dynamicResolutionEnabled && tools.autoFitEnabled && tools.resolutions == 1 &&
           NSEqualSizes(session.lastRequestedSize, NSMakeSize(1280, 800));
}

static BOOL RunCase(SEL action, EntryPoint entry, BOOL drag, BOOL legacy, BOOL withTools, BOOL offline) {
    BOOL fit = action == @selector(toggleAutoFitResolution:);
    BOOL clip = action == @selector(toggleVMwareClipboardSync:);
    BOOL enable = action == @selector(toggleSharedFolders:);
    BOOL add = action == @selector(addSharedFolder:);
    BOOL remove = action == @selector(removeSharedFolder:);
    BOOL permission = action == @selector(toggleSharedFolderReadOnly:);
    NSString *key = fit ? @"AutoFitEnabled" : clip ? @"ClipboardSyncEnabled" : enable ? @"SharedFoldersEnabled" : nil;
    NSString *target = permission || remove ? (offline ? @"Offline" : @"Online") : nil;
    // The second add case must both enable sharing and avoid the offline name.
    BOOL collision = add && drag;
    WindowsSharingFixture *fixture = [[WindowsSharingFixture alloc]
        initWithMachineClass:SharingMachine.class legacyOnly:legacy locked:YES configure:^(NSMutableDictionary *c) {
            [c removeObjectsForKeys:@[@"SSHPort", @"FileSharingPort"]];
            c[@"DragAndDropEnabled"] = @(drag);
            if (legacy) c[@"ClipboardEnabled"] = @NO;
            else if (drag) { // Contradictory old spellings must lose to the primary values.
                c[@"ClipboardEnabled"] = @NO;
                c[@"DynamicResolutionEnabled"] = @YES;
            }
            NSMutableDictionary *online = [c[@"SharedFolders"][0] mutableCopy];
            NSMutableDictionary *missing = [c[@"SharedFolders"][1] mutableCopy];
            online[@"Path"] = [online[@"Path"] stringByAppendingString:@"/."];
            online[@"Metadata"] = @"Keep original path";
            missing[@"Metadata"] = @"External volume";
            if (collision) {
                c[@"SharedFoldersEnabled"] = @NO;
                missing[@"Name"] = @"aDDED";
            }
            c[@"SharedFolders"] = @[online, missing];
        }];
    SharingMachine *machine = (SharingMachine *)fixture.machine;
    SharingSession *session = [[SharingSession alloc] initWithWindow:nil];
    session.machine = machine;
    session.task = (id)[SharingTask new];
    session.resizeArmed = YES;
    session.lastRequestedSize = NSMakeSize(1280, 800);
    NSError *error = nil;
    SharingTools *tools = withTools ? [[SharingTools alloc] initWithError:&error] : nil;
    SharingEditor *editor = nil;
    __block NSUInteger libraryChanges = 0, notifications = 0;
    __block NSDictionary *change;
    NSNotificationCenter *center = NSNotificationCenter.defaultCenter;
    id libraryObserver = [center addObserverForName:@"VIMLibraryChanged" object:nil queue:nil
                                        usingBlock:^(NSNotification *note) { libraryChanges++; }];
    id observer = [center addObserverForName:VIMMachineSettingsChanged object:nil queue:nil
                                 usingBlock:^(NSNotification *note) { notifications++; change = note.userInfo; }];
    @try {
        NSCAssert(!withTools || tools, @"Cannot initialize the disposable VMware Tools controller: %@", error);
        session.vmwareTools = tools;
        sessions[SessionKey(machine)] = session;
        alerts = [NSMutableArray array];
        NSDictionary *before = fixture.snapshot;
        NSDictionary *config = machine.editableConfiguration;
        [tools loadConfiguration:config];
        tools.machine = machine;
        tools.calls = [NSMutableArray array];
        NSCAssert(!tools || (tools.sharedFolders.count == 1 && [tools.sharedFolders[0][@"Name"] isEqual:@"Online"]),
                  @"HGFS should skip the unavailable share");
        BOOL initial = fit ? NO : clip ? !legacy : enable ? YES : permission && offline;
        BOOL next = !initial;
        SEL live = fit ? @selector(setAutoFitEnabled:) : clip ? @selector(setClipboardSyncEnabled:) :
                   enable ? @selector(setSharedFoldersEnabled:) : add ? @selector(addSharedFolderNamed:path:readOnly:enableSharing:error:) :
                   remove ? @selector(removeSharedFolderNamed:) : @selector(setReadOnly:forSharedFolderNamed:);
        NSArray *expectedCalls = tools && !offline ? @[NSStringFromSelector(live)] : @[];
        NSMutableArray *folders = [config[@"SharedFolders"] mutableCopy];
        NSMutableDictionary *edit = [NSMutableDictionary dictionary];
        if (key) {
            edit[key] = @(next);
            if (fit) edit[@"DynamicResolutionEnabled"] = @(next);
            if (clip) edit[@"ClipboardEnabled"] = @(next);
        } else {
            NSUInteger index = offline ? 1 : 0;
            if (add) {
                [folders addObject:@{@"Name":collision ? @"Added-2" : @"Added", @"Path":fixture.addURL.path, @"ReadOnly":@NO}];
                if (collision) edit[@"SharedFoldersEnabled"] = @YES;
            } else if (remove) [folders removeObjectAtIndex:index];
            else {
                NSMutableDictionary *selected = [folders[index] mutableCopy];
                selected[@"ReadOnly"] = @(next);
                folders[index] = selected;
            }
            edit[@"SharedFolders"] = folders;
        }
        RuleTrace trace = {0};
        activeTrace = &trace;
        editor = [[SharingEditor alloc] initWithMachine:machine];
        editor.section = fit ? @"Hardware" : @"Sharing";
        editor.hardwareIndex = fit ? 1 : clip ? 2 : 0;
        [editor render];
        editor.renders = 0;
        SEL buttonAction = add ? @selector(addWindowsSharedFolder:) :
                           remove ? @selector(removeWindowsSharedFolder:) : @selector(toggleWindowsSharedFolderReadOnly:);
        NSButton *button = key ? editor.fields[key] : FindButton(editor.window.contentView, buttonAction, target);
        NSMenu *menu = [session deviceMenuForKind:@"SharedFolders"];
        NSMenuItem *item = FindAction(menu, action, target);
        SharingMenu *view = nil;
        if (fit) {
            view = [[SharingMenu alloc] initWithLibrary:nil];
            view.session = session;
            [view refresh];
        }
        NSMenuItem *viewItem = FindAction(view.viewMenu, @selector(toggleWindowsAutoFit:), nil);
        BOOL ok = button && item && item.target == session && (!fit || (viewItem && viewItem.target == session &&
                  viewItem.state == initial && !session.dynamicResolutionEnabled));
        if (key || permission) ok &= button.state == initial && item.state == initial;
        // Exercise both cancellation paths and repeat a value already selected
        // in Settings. Neither may write, send an effect or issue a notification.
        if (add) {
            chosenFolder = nil;
            if (entry == Settings) SendButton(button, NO);
            else [NSApp sendAction:item.action to:item.target from:item];
            chosenFolder = fixture.addURL;
        } else if (entry == Settings && (key || permission)) {
            SendButton(button, NO);
        }
        ok &= !trace.writes && !tools.calls.count && !notifications && !session.refreshes &&
              !session.resizes && [fixture.snapshot isEqual:before];
        machine.attempts = 0;
        if (entry == Settings) SendButton(button, key || permission);
        else if (entry == Diagnostics) ok &= SendClipboardCommand(session, fixture.root, @(next), @(next));
        else {
            NSMenuItem *sender = entry == View ? viewItem : item;
            ok &= [NSApp sendAction:sender.action to:sender.target from:sender];
        }

        NSMenu *afterMenu = [session deviceMenuForKind:@"SharedFolders"];
        NSMenuItem *afterItem = FindAction(afterMenu, action, target);
        NSButton *afterButton = key ? editor.fields[key] : FindButton(editor.window.contentView, buttonAction, target);
        if (key || permission)
            ok &= afterButton && afterItem && afterButton.state == next && afterItem.state == next;
        if (remove) ok &= !afterItem && !afterButton;
        if (add) {
            NSString *added = folders.lastObject[@"Name"];
            ok &= FindButton(editor.window.contentView, @selector(removeWindowsSharedFolder:), added) &&
                  FindAction(afterMenu, @selector(removeSharedFolder:), added) &&
                  [editor.fields[@"SharedFoldersEnabled"] state] == NSControlStateValueOn;
        }
        if (fit) ok &= session.dynamicResolutionEnabled && viewItem.state == NSControlStateValueOn &&
                       NSEqualSizes(session.lastRequestedSize, NSZeroSize);
        if (tools) {
            ok &= tools.autoFitEnabled == fit && tools.clipboardSyncEnabled == (clip ? next : !legacy) &&
                  tools.sharedFoldersEnabled == !enable && tools.dragAndDropEnabled == drag &&
                  tools.sharedFolders.count == (add ? 2 : remove && !offline ? 0 : 1);
            if (permission && !offline) ok &= [tools.sharedFolders[0][@"ReadOnly"] boolValue];
            if (add) {
                // HGFS stores realpath, while the plist must keep the picker URL.
                NSDictionary *added = tools.sharedFolders.lastObject;
                char path[PATH_MAX];
                ok &= [added[@"Name"] isEqual:folders.lastObject[@"Name"]] && [added[@"ReadOnly"] isEqual:@NO] &&
                      realpath(fixture.addURL.fileSystemRepresentation, path) && [added[@"Path"] isEqual:@(path)];
            }
            ok &= [tools.calls isEqual:expectedCalls] && tools.callbacks == expectedCalls.count;
        }
        activeTrace = NULL;

        NSDictionary *after = fixture.snapshot;
        NSMutableDictionary *pending = [before[@"Pending"][@"Settings"] mutableCopy];
        [pending addEntriesFromDictionary:edit];
        NSMutableDictionary *published = [before[@"Machine"] mutableCopy];
        [published addEntriesFromDictionary:pending];
        ok &= machine.result.state == VIMSettingsQueued && !machine.result.error && machine.attempts == 1 &&
              [machine.submitted isEqual:edit] && [machine.result.changes isEqual:edit] &&
              [after[@"Pending"] isEqual:@{@"Settings":pending}] &&
              [after[@"Machine"] isEqual:before[@"Machine"]] && [after[@"Launch"] isEqual:before[@"Launch"]] &&
              !alerts.count && !trace.portLookups && !trace.consistency && trace.writes == 1 &&
              notifications == 1 && [change[@"Identifier"] isEqual:machine.configuration[@"Identifier"]] &&
              [change[@"Keys"] isEqual:[NSSet setWithArray:edit.allKeys]] && !libraryChanges &&
              editor.renders <= 1 && session.refreshes == 1 && session.resizes == fit;
        ok &= machine.stagedFolders == (add || permission) &&
              [[machine.checkedRules sortedArrayUsingSelector:@selector(compare:)]
               isEqual:[edit.allKeys sortedArrayUsingSelector:@selector(compare:)]];
        NSString *traceLine = [NSString stringWithFormat:
            @"%s %@ tools=%d drag=%d legacy=%d offline=%d keys=[%@] rules=[%@] calls=[%@] "
             "saves=%u full=%u folders=%u ports=%u notifications=%lu library=%lu renders=%lu refreshes=%lu resizes=%lu",
             EntryNames[entry], NSStringFromSelector(action), withTools, drag, legacy, offline, Keys(machine.submitted),
             [machine.checkedRules componentsJoinedByString:@","], [tools.calls componentsJoinedByString:@","] ?: @"",
             trace.writes, trace.consistency, machine.stagedFolders, trace.portLookups,
             (unsigned long)notifications, (unsigned long)libraryChanges,
             (unsigned long)editor.renders, (unsigned long)session.refreshes, (unsigned long)session.resizes];
        if (fit && tools && entry == View) ok &= CheckRapidAutoFit(session, tools);
        [fixture unlock];
        RuleTrace replay = {0};
        activeTrace = &replay;
        ok &= [machine applyPendingChanges:&error] && !replay.portLookups &&
              replay.folders == [edit[@"SharedFolders"] count];
        activeTrace = NULL;
        ok &= [[VIMMachine loadURL:machine.URL error:&error].configuration isEqual:published];
        printf("%s %s\n", ok ? "PASS" : "FAIL", traceLine.UTF8String);
        if (!ok && (alerts.count || machine.result.error || error))
            NSLog(@"Failure: %@", alerts.firstObject ?: machine.result.error ?: error);
        return ok;
    } @finally {
        activeTrace = NULL;
        [center removeObserver:observer];
        [center removeObserver:libraryObserver];
        [session.resizeTimer invalidate];
        [sessions removeObjectForKey:SessionKey(machine)];
        [tools stop];
        [editor close];
        [fixture tearDown];
    }
}

// A BOOL failure is meaningful even when the controller supplies no NSError.
// Phase 6 covers reconciliation. Here verify that no failure goes unnoticed.
static BOOL CheckFailedFolderOperation(SEL action) {
    WindowsSharingFixture *fixture = [[WindowsSharingFixture alloc] initWithMachineClass:SharingMachine.class
                                                                            legacyOnly:NO locked:YES];
    SharingMachine *machine = (SharingMachine *)fixture.machine;
    SharingSession *session = [[SharingSession alloc] initWithWindow:nil];
    session.machine = machine;
    SharingTools *tools = [[SharingTools alloc] initWithError:nil];
    NSCAssert(tools, @"Cannot initialize controller");
    @try {
        session.vmwareTools = tools;
        sessions[SessionKey(machine)] = session;
        [tools loadConfiguration:machine.configuration];
        NSArray *before = tools.sharedFolders;
        tools.machine = machine;
        tools.calls = [NSMutableArray array];
        tools.rejectFolderOperations = YES;
        alerts = [NSMutableArray array];
        chosenFolder = fixture.addURL;
        NSMenuItem *item = FindAction([session deviceMenuForKind:@"SharedFolders"], action, nil);
        BOOL ok = item && [NSApp sendAction:item.action to:item.target from:item] &&
                  machine.result.state == VIMSettingsQueued && tools.calls.count == 1 &&
                  [tools.sharedFolders isEqual:before] && alerts.count == 1 &&
                  [alerts.firstObject.userInfo[@"Setting"] isEqual:@"SharedFolders"];
        printf("%s: failed live %s reported once after persistence\n", ok ? "PASS" : "FAIL", sel_getName(action));
        return ok;
    } @finally {
        [sessions removeObjectForKey:SessionKey(machine)];
        [tools stop];
        [fixture tearDown];
    }
}

#import "sharing-forwarding-tests.h"

int main(int argc, const char **argv) { @autoreleasepool {
    if (argc != 2 || strcmp(argv[1], "--sharing-regression")) return 2;
    [NSApplication sharedApplication];
    sessions = [NSMutableDictionary dictionary];
    // Redirect clipboard and picker access throughout the test process.
    NSPasteboard *clipboard = [NSPasteboard pasteboardWithUniqueName];
    Method method = class_getClassMethod(NSPasteboard.class, @selector(generalPasteboard));
    IMP replacement = imp_implementationWithBlock(^NSPasteboard *(id receiver) { return clipboard; });
    IMP original = method_setImplementation(method, replacement);
    Method picker = class_getClassMethod(NSOpenPanel.class, @selector(openPanel));
    IMP stub = imp_implementationWithBlock(^SharingPicker *(id receiver) { return [SharingPicker new]; });
    IMP originalPicker = method_setImplementation(picker, stub);
    unsigned cases = 0, failures = 0;
    @try {
        SEL actions[] = { @selector(toggleAutoFitResolution:), @selector(toggleVMwareClipboardSync:),
                          @selector(toggleSharedFolders:), @selector(addSharedFolder:),
                          @selector(toggleSharedFolderReadOnly:), @selector(removeSharedFolder:) };
        for (NSNumber *legacy in @[@NO, @YES]) for (NSNumber *drag in @[@NO, @YES])
        for (NSNumber *tools in @[@NO, @YES]) {
            for (SEL *action = actions; action < actions + sizeof(actions) / sizeof(actions[0]); action++) {
                EntryPoint last = *action == @selector(toggleAutoFitResolution:) ? View :
                                  *action == @selector(toggleVMwareClipboardSync:) ? Diagnostics : Settings;
                for (EntryPoint entry = Toolbar; entry <= last; entry++) @autoreleasepool {
                    if (entry == View && last == Diagnostics) continue;
                    cases++;
                    if (!RunCase(*action, entry, drag.boolValue, legacy.boolValue, tools.boolValue, NO)) failures++;
                    if (tools.boolValue && (*action == @selector(toggleSharedFolderReadOnly:) || *action == @selector(removeSharedFolder:))) {
                        cases++;
                        if (!RunCase(*action, entry, drag.boolValue, legacy.boolValue, YES, YES)) failures++;
                    }
                }
            }
        }
        for (NSString *action in @[@"addSharedFolder:", @"toggleSharedFolderReadOnly:", @"removeSharedFolder:"]) {
            cases++;
            if (!CheckFailedFolderOperation(NSSelectorFromString(action))) failures++;
        }
        cases += 3;
        if (!CheckUncommittedActions()) failures++;
        if (!CheckMacClipboard()) failures++;
        if (!CheckForwardingSettings()) failures++;
    } @finally {
        method_setImplementation(picker, originalPicker);
        imp_removeBlock(stub);
        method_setImplementation(method, original);
        imp_removeBlock(replacement);
        [clipboard releaseGlobally];
    }
    printf("%s: %u cases, %u failures\n", argv[1], cases, failures);
    return failures ? 1 : 0;
} }
