#import "VIMLocalization.h"
#import "VIMMenuController.h"
#import "VIMFeatureFlags.h"
#import "VIMLibraryViewController.h"
#import "VIMMachine.h"
#import "VIMSession.h"
#import "VIMMetalView.h"
#import "AppDelegate.h"
#import "VIMSymbolImages.h"
#import "VIMToolbarAppearance.h"

@interface VIMSession (VIMBootMenuActions)
@property(nonatomic, readonly) VIMMachine *machine;
- (IBAction)restartToBIOSBootMenu:(id)sender;
- (void)installWindowsVMwareTools:(id)sender;
- (void)installWindowsVirtIOGPUDrivers:(id)sender;
@end

@interface VIMMenuController ()
@property VIMLibraryViewController *library;
@property NSMenu *fileMenu;
@property NSMenu *viewMenu;
@property NSMenuItem *editItem;
@property NSMenu *hostEditMenu;
@property NSMenu *guestEditMenu;
@property NSMenuItem *actionsItem;
@property NSMenuItem *devicesItem;
@property BOOL guestContext;
@end
@implementation VIMMenuController
- (instancetype)initWithLibrary:(VIMLibraryViewController *)library {
    if((self=[super init])) {
        self.library=library;
        NSMenu *main=NSApp.mainMenu;
        NSMenuItem *legacy=VIMMenuItem(main, @"vim.mac");if(legacy)[main removeItem:legacy];
        self.fileMenu=VIMMenuItem(main, @"vim.file").submenu;
        self.fileMenu.autoenablesItems=YES;
        // Do not inherit the document-template menu's Print/Recent sections.
        self.fileMenu.minimumWidth=0;
        self.editItem=VIMMenuItem(main, @"vim.edit");self.hostEditMenu=self.editItem.submenu;
        self.guestEditMenu=[[NSMenu alloc] initWithTitle:VIMLocalized(@"menu.edit", @"Edit")];
        NSArray *editTitles=@[VIMLocalized(@"menu.undo", @"Undo"),VIMLocalized(@"menu.cut", @"Cut"),VIMLocalized(@"menu.copy", @"Copy"),VIMLocalized(@"menu.paste", @"Paste"),VIMLocalized(@"menu.select-all", @"Select All")],*editActions=@[@"undo:",@"cut:",@"copy:",@"paste:",@"selectAll:"],*editKeys=@[@"z",@"x",@"c",@"v",@"a"];
        for(NSUInteger i=0;i<editTitles.count;i++){if(i==1)[self.guestEditMenu addItem:NSMenuItem.separatorItem];[self.guestEditMenu addItemWithTitle:editTitles[i] action:NSSelectorFromString(editActions[i]) keyEquivalent:editKeys[i]];}
        self.guestEditMenu.delegate=self;self.hostEditMenu.delegate=self;
        NSMenuItem *view=VIMMenuItem(main, @"vim.view");
        if(!view){view=[[NSMenuItem alloc] initWithTitle:VIMLocalized(@"library.view", @"View") action:nil keyEquivalent:@""];[main insertItem:view atIndex:MIN(3,main.numberOfItems)];}
        view.identifier=@"vim.view";self.viewMenu=[[NSMenu alloc] initWithTitle:VIMLocalized(@"library.view", @"View")];view.submenu=self.viewMenu;
        self.fileMenu.delegate=self;self.viewMenu.delegate=self;
        self.actionsItem=[[NSMenuItem alloc] initWithTitle:VIMLocalized(@"menu.actions", @"Actions") action:nil keyEquivalent:@""];self.actionsItem.submenu=[[NSMenu alloc] initWithTitle:VIMLocalized(@"menu.actions", @"Actions")];self.actionsItem.submenu.delegate=self;
        self.devicesItem=[[NSMenuItem alloc] initWithTitle:VIMLocalized(@"menu.devices", @"Devices") action:nil keyEquivalent:@""];self.devicesItem.submenu=[[NSMenu alloc] initWithTitle:VIMLocalized(@"menu.devices", @"Devices")];self.devicesItem.submenu.delegate=self;
        self.actionsItem.identifier=@"vim.actions";self.devicesItem.identifier=@"vim.devices";
        NSInteger index=[main indexOfItem:view]+1;[main insertItem:self.actionsItem atIndex:index];[main insertItem:self.devicesItem atIndex:index+1];
        NSMenu *windows=NSApp.windowsMenu?:VIMMenuItem(main, @"vim.window").submenu;
        if(windows){[windows addItem:NSMenuItem.separatorItem];[windows addItemWithTitle:VIMLocalized(@"menu.library", @"Library") action:@selector(showLibrary:) keyEquivalent:@""].target=NSApp.delegate;}
        for(NSString *name in @[NSWindowDidBecomeKeyNotification,NSWindowDidResignKeyNotification,NSWindowWillCloseNotification,@"VIMLibraryChanged",VIMMachineSettingsChanged])
            [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(contextChanged:) name:name object:nil];
        [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(machineSettingsChanged:) name:VIMMachineSettingsChanged object:nil];
        [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(machineSettingsChanged:) name:VIMSharingStateInvalidated object:nil];
        [self refresh];
    }return self;
}
- (void)dealloc {[NSNotificationCenter.defaultCenter removeObserver:self];}
- (NSWindow *)activeWindow {
    NSWindow *window=NSApp.keyWindow;while(window.isSheet)window=window.sheetParent;
    // A real key panel (About, Help search, etc.) is not a guest context. Only
    // use the main window when menu tracking temporarily leaves no key window.
    // Rebuilding remains deferred out of tracking in contextChanged: below.
    return window?:NSApp.mainWindow;
}
- (VIMSession *)session {id controller=self.activeWindow.windowController;return [controller isKindOfClass:VIMSession.class]?controller:nil;}
- (void)machineSettingsChanged:(NSNotification *)note {
    // Keep the current submenu intact, including during menu tracking.
    NSDictionary *changes=note.userInfo[@"Changes"];
    if(!changes[@"AutoFitEnabled"]&&!changes[@"RetinaEnabled"]&&!changes[@"AutoDisplayScalingEnabled"])return;
    NSMenu *resolution=VIMMenuItem(self.viewMenu,@"vim.resolution").submenu;
    for(NSMenuItem *item in resolution.itemArray) {
        VIMSession *session=item.target;
        if(![session isKindOfClass:VIMSession.class]||![session.machineIdentifier isEqual:note.userInfo[@"Identifier"]])continue;
        if(item.action==@selector(toggleWindowsAutoFit:)&&changes[@"AutoFitEnabled"])
            item.state=[changes[@"AutoFitEnabled"] boolValue]?NSControlStateValueOn:NSControlStateValueOff;
        if((item.action==@selector(toggleWindowsRetinaMode:)&&changes[@"RetinaEnabled"])||
           (item.action==@selector(toggleWindowsAutoDisplayScaling:)&&(changes[@"RetinaEnabled"]||changes[@"AutoDisplayScalingEnabled"])))
            item.enabled=[session validateMenuItem:item];
    }
}
- (void)contextChanged:(NSNotification *)note {
    [NSObject cancelPreviousPerformRequestsWithTarget:self selector:@selector(refresh) object:nil];
    // Menu tracking runs a nested run loop. A main-queue block can run inside
    // it and replace the very submenu AppKit is laying out. Wait for normal UI
    // dispatch before rebuilding any menu hierarchy.
    [self performSelector:@selector(refresh) withObject:nil afterDelay:0 inModes:@[NSDefaultRunLoopMode]];
}
- (NSMenuItem *)add:(NSString *)title action:(SEL)action key:(NSString *)key to:(NSMenu *)menu target:(id)target {
    NSMenuItem *item=[menu addItemWithTitle:title action:action keyEquivalent:key];item.target=target;return item;
}
- (void)refresh {
    VIMSession *session=self.session;BOOL guest=session!=nil;self.guestContext=guest;
    NSMenu *edit=guest?self.guestEditMenu:self.hostEditMenu;
    if(self.editItem.submenu!=edit)self.editItem.submenu=edit;
    // Keep the menu bar stable across library, creation and guest windows.
    // A non-guest context has no retained session targets or actionable items.
    self.actionsItem.hidden=self.devicesItem.hidden=NO;
    [self buildGuestMenus:session];
    [self.fileMenu removeAllItems];
    if(!guest) {
        [self add:VIMLocalized(@"menu.new-virtual-intel-mac", @"New Virtual Machine…") action:@selector(newMac:) key:@"n" to:self.fileMenu target:NSApp.delegate];
        [self add:VIMLocalized(@"menu.open-virtual-intel-mac", @"Open Virtual Machine…") action:@selector(openExistingMac:) key:@"o" to:self.fileMenu target:self.library];
        VIMMachine *selected=self.library.selectedMachine;
        if(selected&&self.activeWindow==self.library.view.window) {
            [self.fileMenu addItem:NSMenuItem.separatorItem];
            NSMenuItem *move=[self add:VIMLocalized(@"library.move", @"Move…") action:@selector(moveSelectedMachine:) key:@"" to:self.fileMenu target:self.library];
            move.enabled=![VIMSession isRunningMachine:selected]&&![VIMLibraryViewController isMovingPackageURL:selected.URL];
            NSMenuItem *remove=[self add:[NSString stringWithFormat:VIMLocalized(@"library.remove.named", @"Remove “%@”"),selected.name] action:@selector(removeSelectedMachine:) key:@"" to:self.fileMenu target:self.library];remove.enabled=![VIMSession isRunningMachine:selected];
        }
        [self.fileMenu addItem:NSMenuItem.separatorItem];
    }
    [self add:VIMLocalized(@"menu.close-window", @"Close Window") action:@selector(performClose:) key:@"w" to:self.fileMenu target:nil];
    [self.viewMenu removeAllItems];
    if(guest) {
        NSMenuItem *full=[self add:(self.activeWindow.styleMask&NSWindowStyleMaskFullScreen)?VIMLocalized(@"menu.exit-full-screen", @"Exit Full Screen"):VIMLocalized(@"menu.enter-full-screen", @"Enter Full Screen") action:@selector(toggleFullScreen:) key:@"f" to:self.viewMenu target:self.activeWindow];full.keyEquivalentModifierMask=NSEventModifierFlagControl|NSEventModifierFlagCommand;
        NSMenuItem *hideMenuBar=[self add:VIMLocalized(@"menu.hide-menu-bar-in-full-screen", @"Hide Menu Bar in Full Screen") action:@selector(toggleHideMenuBarInFullScreen:) key:@"" to:self.viewMenu target:self];
        hideMenuBar.state=[NSUserDefaults.standardUserDefaults boolForKey:@"VIMHideMenuBarInFullScreen"]?NSControlStateValueOn:NSControlStateValueOff;
        [self.viewMenu addItem:NSMenuItem.separatorItem];
        if(session.isWindowsGuest) {
            NSMenuItem *res=[self.viewMenu addItemWithTitle:VIMLocalized(@"ui.resolution", @"Resolution") action:nil keyEquivalent:@""];res.identifier=@"vim.resolution";res.submenu=[NSMenu new];
            NSMenuItem *autofit=[self add:VIMLocalized(@"menu.auto-fit-window", @"Auto-Fit Window Resolution") action:@selector(toggleWindowsAutoFit:) key:@"" to:res.submenu target:session];
            autofit.state=session.dynamicResolutionEnabled?NSControlStateValueOn:NSControlStateValueOff;
            NSMenuItem *retinaItem=[self add:VIMLocalized(@"menu.use-full-resolution-for-retina", @"Use Full Resolution for Retina Display") action:@selector(toggleWindowsRetinaMode:) key:@"" to:res.submenu target:session];
            retinaItem.state=session.windowsRetinaEnabled?NSControlStateValueOn:NSControlStateValueOff;
            if(session.windowsSupportsDisplayScaling) {
                NSMenuItem *dpiItem=[self add:VIMLocalized(@"menu.auto-adjust-windows-ui-size", @"Automatically Adjust Windows UI Size") action:@selector(toggleWindowsAutoDisplayScaling:) key:@"" to:res.submenu target:session];
                dpiItem.state=session.windowsAutoDisplayScalingEnabled?NSControlStateValueOn:NSControlStateValueOff;
                dpiItem.enabled=session.windowsRetinaEnabled;
            }
        } else {
            NSMenuItem *retina=[self.viewMenu addItemWithTitle:session.supportsRetinaDisplay?VIMLocalized(@"ui.retina-resolution", @"Retina Resolution"):VIMLocalized(@"ui.resolution", @"Resolution") action:nil keyEquivalent:@""];retina.identifier=@"vim.resolution";retina.submenu=[NSMenu new];
            for(NSUInteger i=0;i<3;i++) {
                if(i==1&&!session.supportsRetinaDisplay)continue;
                NSMenuItem *item=[self add:@[VIMLocalized(@"settings.more-space", @"More Space"),VIMLocalized(@"settings.best-for-retina-display", @"Best for Retina display"),VIMLocalized(@"ui.scaled", @"Scaled")][i] action:@selector(changeRetinaMode:) key:@"" to:retina.submenu target:session];item.tag=i;item.state=[session.displayMode isEqual:@[@"space",@"retina",@"scaled"][i]]?NSControlStateValueOn:NSControlStateValueOff;
            }
        }
        NSMenuItem *filter=[self.viewMenu addItemWithTitle:VIMLocalized(@"menu.scaling-filter", @"Scaling Filter") action:nil keyEquivalent:@""];filter.submenu=[NSMenu new];
        NSMutableArray *filterValues=[@[@"auto",@"nearest",@"linear"] mutableCopy];
        NSString *autoFilter=session.automaticDisplayScalingFilter;
        NSString *effectiveFilter=session.effectiveDisplayScalingFilter;
        if([VIMMetalView supportsMetalFXScaling]||[session.displayScalingFilter isEqual:@"metalfx"]||[effectiveFilter isEqual:@"metalfx"]||[autoFilter isEqual:@"metalfx"])[filterValues addObject:@"metalfx"];
        [filterValues addObject:@"fsr1"];
        NSString *autoName=[autoFilter isEqual:@"nearest"]?VIMLocalized(@"settings.nearest-neighbor", @"Nearest Neighbor"):
            ([autoFilter isEqual:@"metalfx"]?VIMLocalized(@"settings.scaling-filter.metalfx", @"MetalFX"):
            ([autoFilter isEqual:@"fsr1"]?VIMLocalized(@"settings.scaling-filter.fsr1", @"FSR 1.0"):VIMLocalized(@"ui.linear", @"Linear")));
        for(NSString *value in filterValues) {
            NSString *title=[value isEqual:@"auto"]?[NSString stringWithFormat:VIMLocalized(@"settings.scaling-filter.auto", @"Automatic (%@)"),autoName]:
                ([value isEqual:@"nearest"]?VIMLocalized(@"settings.nearest-neighbor", @"Nearest Neighbor"):
                ([value isEqual:@"metalfx"]?VIMLocalized(@"settings.scaling-filter.metalfx", @"MetalFX"):
                ([value isEqual:@"fsr1"]?VIMLocalized(@"settings.scaling-filter.fsr1", @"FSR 1.0"):VIMLocalized(@"ui.linear", @"Linear"))));
            NSMenuItem *item=[self add:title action:@selector(changeDisplayScalingFilter:) key:@"" to:filter.submenu target:session];
            item.representedObject=value;item.state=[session.displayScalingFilter isEqual:value]?NSControlStateValueOn:NSControlStateValueOff;
        }
        if(session.windowsGuest) {
            NSMenuItem *refresh=[self.viewMenu addItemWithTitle:VIMLocalized(@"menu.refresh-rate", @"Refresh Rate") action:nil keyEquivalent:@""];refresh.submenu=[NSMenu new];
            NSArray *rates=@[@"auto",@"60",@"75",@"90",@"120",@"144"];
            for(NSString *value in rates) {
                NSString *title=[value isEqual:@"auto"]?
                    [NSString stringWithFormat:VIMLocalized(@"menu.refresh-rate.auto", @"Automatic (%lu Hz)"),(unsigned long)session.detectedHostRefreshRateHz]:
                    [NSString stringWithFormat:@"%@ Hz",value];
                NSMenuItem *item=[self add:title action:@selector(changeDisplayRefreshRate:) key:@"" to:refresh.submenu target:session];
                item.representedObject=value;item.state=[session.displayRefreshRate isEqual:value]?NSControlStateValueOn:NSControlStateValueOff;
            }
        }
        [self add:VIMLocalized(@"menu.reset-recommended-size", @"Reset to Recommended Size") action:@selector(resetToRecommendedWindowSize:) key:@"" to:self.viewMenu target:session];
        [self.viewMenu addItem:NSMenuItem.separatorItem];
        if(VIMPerformanceHUDEnabled()) {
            NSMenuItem *hudItem=[self add:VIMLocalized(@"menu.performance-hud", @"Performance HUD") action:@selector(togglePerformanceHUD:) key:@"p" to:self.viewMenu target:session];
            hudItem.keyEquivalentModifierMask=NSEventModifierFlagCommand;
            NSMenuItem *perfItem=[self add:VIMLocalized(@"session.performance-monitor", @"Performance Monitor") action:@selector(showPerformanceMonitor:) key:@"p" to:self.viewMenu target:session];
            perfItem.keyEquivalentModifierMask=NSEventModifierFlagOption|NSEventModifierFlagCommand;
            perfItem.alternate=YES;
        } else {
            NSMenuItem *perfItem=[self add:VIMLocalized(@"session.performance-monitor", @"Performance Monitor") action:@selector(showPerformanceMonitor:) key:@"p" to:self.viewMenu target:session];
            perfItem.keyEquivalentModifierMask=NSEventModifierFlagOption|NSEventModifierFlagCommand;
        }
        [self add:VIMLocalized(@"menu.take-screenshot", @"Take Screenshot…") action:@selector(takeScreenshot:) key:@"" to:self.viewMenu target:session];
    } else {
        for(NSUInteger i=0;i<2;i++){NSMenuItem *item=[self add:i?VIMLocalized(@"menu.compact-view", @"Compact View"):VIMLocalized(@"menu.expanded-view", @"Expanded View") action:@selector(setDensity:) key:@"" to:self.viewMenu target:self];item.tag=i;item.state=self.library.compact==(i==1)?NSControlStateValueOn:NSControlStateValueOff;}
        [self.viewMenu addItem:NSMenuItem.separatorItem];
        NSMenuItem *arrange=[self.viewMenu addItemWithTitle:VIMLocalized(@"menu.arrange-by", @"Arrange By") action:nil keyEquivalent:@""];arrange.submenu=[[NSMenu alloc] initWithTitle:VIMLocalized(@"menu.arrange-by", @"Arrange By")];
        NSArray *names=@[@"Name",@"Type",@"macOS Release",@"Date Last Opened",@"Date Created",@"Size",@"Tags",@"None"];
        NSArray *keys=@[@"1",@"2",@"7",@"3",@"4",@"5",@"6",@"0"];
        for(NSUInteger i=0;i<names.count;i++) {
            if(i==names.count-1)[arrange.submenu addItem:NSMenuItem.separatorItem];
            NSMenuItem *item=[self add:VIMLocalizedLabel(names[i]) action:@selector(arrange:) key:keys[i] to:arrange.submenu target:self];
            item.keyEquivalentModifierMask=NSEventModifierFlagControl|NSEventModifierFlagCommand;item.representedObject=names[i];item.state=[self.library.arrangement isEqual:names[i]]?NSControlStateValueOn:NSControlStateValueOff;
        }
        [self.viewMenu addItem:NSMenuItem.separatorItem];
        NSMenuItem *perfItem=[self add:VIMLocalized(@"session.performance-monitor", @"Performance Monitor") action:@selector(showSelectedPerformanceMonitor:) key:@"p" to:self.viewMenu target:self.library];
        perfItem.keyEquivalentModifierMask=NSEventModifierFlagOption|NSEventModifierFlagCommand;
    }
    [self.viewMenu addItem:NSMenuItem.separatorItem];
    NSMenuItem *compact=[self add:VIMLocalized(@"vimmenucontroller.compact-toolbar", @"Compact Toolbar") action:@selector(toggleCompactToolbar:) key:@"" to:self.viewMenu target:self];
    compact.state=VIMCompactToolbarEnabled()?NSControlStateValueOn:NSControlStateValueOff;
    NSMenuItem *toolbar=[self add:self.activeWindow.toolbar.visible?VIMLocalized(@"menu.hide-toolbar", @"Hide Toolbar"):VIMLocalized(@"menu.show-toolbar", @"Show Toolbar") action:@selector(toggleToolbarShown:) key:@"t" to:self.viewMenu target:self];
    toolbar.keyEquivalentModifierMask=NSEventModifierFlagOption|NSEventModifierFlagCommand;
}
- (void)toggleHideMenuBarInFullScreen:(id)sender {
    NSUserDefaults *defaults=NSUserDefaults.standardUserDefaults;
    [defaults setBool:![defaults boolForKey:@"VIMHideMenuBarInFullScreen"] forKey:@"VIMHideMenuBarInFullScreen"];
    [VIMSession fullScreenMenuBarPreferenceChanged];
    [NSNotificationCenter.defaultCenter postNotificationName:@"VIMFullScreenMenuBarPreferenceChanged" object:nil];
    [self refresh];
}
- (void)toggleCompactToolbar:(id)sender {
    [NSUserDefaults.standardUserDefaults setBool:!VIMCompactToolbarEnabled() forKey:@"VIMCompactToolbar"];
    for(NSWindow *window in NSApp.windows)if(VIMUsesUnifiedToolbar(window)) {
        // AppKit caches custom/group view metrics when inserting toolbar items.
        // Recreate them in the new style rather than retaining clipped frames.
        NSToolbar *toolbar=window.toolbar;
        NSArray *identifiers=[toolbar.items valueForKey:@"itemIdentifier"];
        while(toolbar.items.count)[toolbar removeItemAtIndex:toolbar.items.count-1];
        VIMApplyToolbarAppearance(window);
        for(NSUInteger i=0;i<identifiers.count;i++)[toolbar insertItemWithItemIdentifier:identifiers[i] atIndex:i];
        [window.contentView.superview layoutSubtreeIfNeeded];
    }
    [self contextChanged:nil];
}
- (void)toggleToolbarShown:(id)sender {
    [self.activeWindow toggleToolbarShown:sender];[self refresh];
}
- (void)buildGuestMenus:(VIMSession *)session {
    NSMenu *actions=self.actionsItem.submenu,*devices=self.devicesItem.submenu;[actions removeAllItems];[devices removeAllItems];
    actions.autoenablesItems=devices.autoenablesItems=session!=nil;
    NSString *pauseTitle=session.isPaused?VIMLocalized(@"menu.resume", @"Resume"):VIMLocalized(@"menu.pause", @"Pause");
    NSString *pauseSymbol=session.isPaused?@"play.fill":@"pause.fill";
    NSArray *titles=@[VIMLocalized(@"library.start", @"Start"),pauseTitle,VIMLocalized(@"menu.shut-down", @"Shut Down"),VIMLocalized(@"menu.stop", @"Stop…"),VIMLocalized(@"menu.reset", @"Reset…")],*selectors=@[@"startAgain:",@"togglePause:",@"shutdown:",@"forceStop:",@"resetMachine:"];
    NSArray *symbols=@[@"power",pauseSymbol,@"power.circle",@"stop.fill",@"arrow.counterclockwise"];
    for(NSUInteger i=0;i<titles.count;i++) {
        if(i==1||i==3)[actions addItem:NSMenuItem.separatorItem];
        NSString *key=(i==1)?@"p":@"";
        NSMenuItem *item=[self add:titles[i] action:NSSelectorFromString(selectors[i]) key:key to:actions target:session];
        if(i==1)item.keyEquivalentModifierMask=NSEventModifierFlagControl|NSEventModifierFlagCommand;
        item.image=VIMSystemSymbolImage(symbols[i],titles[i]);item.enabled=session!=nil;
#if defined(__MAC_OS_X_VERSION_MAX_ALLOWED) && __MAC_OS_X_VERSION_MAX_ALLOWED >= 270000
        if(@available(macOS 27.0,*))item.preferredImageVisibility=NSMenuItemImageVisibilityVisible;
#endif
    }
    if(session.supportsFirmwareBootMenu) {
        NSString *fwTitle=session.supportsSeaBIOSBootMenu?
            VIMLocalized(@"menu.start-to-bios-boot-menu", @"Start to BIOS Boot Menu"):
            VIMLocalized(@"menu.start-to-uefi-firmware", @"Start to UEFI Firmware");
        NSMenuItem *fwItem=[self add:fwTitle action:@selector(bootToUEFIFirmware:) key:@"" to:actions target:session];
        fwItem.image=VIMSystemSymbolImage(@"cpu",fwTitle);fwItem.enabled=YES;
#if __MAC_OS_X_VERSION_MAX_ALLOWED >= 270000
        if(@available(macOS 27.0,*))fwItem.preferredImageVisibility=NSMenuItemImageVisibilityVisible;
#endif
    }
    if(session&&!session.windowsGuest) {
        [actions addItem:NSMenuItem.separatorItem];
        NSMenuItem *apps=[self add:VIMLocalized(@"menu.download-apps", @"Download Apps…") action:@selector(downloadApps:) key:@"" to:actions target:session];
        apps.image=VIMAppsSymbolImage();apps.enabled=YES;
#if defined(__MAC_OS_X_VERSION_MAX_ALLOWED) && __MAC_OS_X_VERSION_MAX_ALLOWED >= 270000
        if(@available(macOS 27.0,*))apps.preferredImageVisibility=NSMenuItemImageVisibilityVisible;
#endif
    } else if(session&&session.windowsGuest) {
        [actions addItem:NSMenuItem.separatorItem];
        NSMenuItem *tools=[self add:VIMLocalized(@"session.install-vmware-tools", @"Install VMware Tools") action:@selector(installWindowsVMwareTools:) key:@"" to:actions target:session];
        tools.image=[NSImage imageWithSystemSymbolName:@"wrench.and.screwdriver" accessibilityDescription:nil];tools.enabled=YES;
        NSMenuItem *virtioGPU=nil;
        if(![session.machine.guest isEqual:@"winxp"]) {
            virtioGPU=[self add:VIMLocalized(@"session.install-virtio-gpu-drivers", @"Install VirtIO GPU Drivers") action:@selector(installWindowsVirtIOGPUDrivers:) key:@"" to:actions target:session];
            virtioGPU.image=[NSImage imageWithSystemSymbolName:@"display" accessibilityDescription:nil];virtioGPU.enabled=YES;
        }
#if defined(__MAC_OS_X_VERSION_MAX_ALLOWED) && __MAC_OS_X_VERSION_MAX_ALLOWED >= 270000
        if(@available(macOS 27.0,*)){tools.preferredImageVisibility=NSMenuItemImageVisibilityVisible;virtioGPU.preferredImageVisibility=NSMenuItemImageVisibilityVisible;}
#endif
    }
    [actions addItem:NSMenuItem.separatorItem];
    NSMenuItem *snapshots=nil;
    if(VIMSnapshotsEnabled()) {
        snapshots=[self add:VIMLocalized(@"menu.snapshots", @"Snapshots…") action:@selector(showSnapshots:) key:@"" to:actions target:session];
        snapshots.image=[NSImage imageWithSystemSymbolName:@"clock.arrow.circlepath" accessibilityDescription:nil];snapshots.enabled=session!=nil;
    }
    NSMenuItem *configure=[self add:VIMLocalized(@"library.configure", @"Configure…") action:@selector(configureMachine:) key:@"" to:actions target:session];configure.image=[NSImage imageWithSystemSymbolName:@"gearshape" accessibilityDescription:nil];configure.enabled=session!=nil;
    [actions addItem:NSMenuItem.separatorItem];
    NSMenuItem *d3dmetal=[self add:VIMLocalized(@"menu.d3dmetal-setup", @"D3DMetal Setup…") action:@selector(showD3DMetalSetup:) key:@"" to:actions target:NSApp.delegate];
    d3dmetal.image=[NSImage imageWithSystemSymbolName:@"cube.transparent" accessibilityDescription:nil];d3dmetal.enabled=YES;
#if defined(__MAC_OS_X_VERSION_MAX_ALLOWED) && __MAC_OS_X_VERSION_MAX_ALLOWED >= 270000
    if(@available(macOS 27.0,*)){configure.preferredImageVisibility=NSMenuItemImageVisibilityVisible;snapshots.preferredImageVisibility=NSMenuItemImageVisibilityVisible;d3dmetal.preferredImageVisibility=NSMenuItemImageVisibilityVisible;}
#endif
    for(NSString *name in @[@"Network",@"Sound Output",@"Microphone",@"CD/DVD",@"USB",@"Sharing",@"Keyboard"]) {
        if([name isEqual:@"Sharing"]&&!session)continue;
        NSMenuItem *item=[devices addItemWithTitle:VIMLocalizedLabel(name) action:nil keyEquivalent:@""];
        if(!session) {
            item.enabled=NO;item.submenu=[NSMenu new];item.submenu.autoenablesItems=NO;
            NSMenuItem *placeholder=[item.submenu addItemWithTitle:VIMLocalized(@"menu.no-virtual-mac-selected", @"No Virtual Machine Selected") action:nil keyEquivalent:@""];placeholder.enabled=NO;
            continue;
        }
        if(![name isEqual:@"Sharing"]){item.submenu=[session deviceMenuForKind:name];continue;}
        NSMenu *sharingMenu=session.windowsGuest?[session deviceMenuForKind:@"Sharing"]:nil;
        if(sharingMenu&&sharingMenu.numberOfItems>0) {
            item.submenu=sharingMenu;
        } else {
            item.submenu=[NSMenu new];
            [self add:VIMLocalized(@"menu.file-sharing", @"File Sharing…") action:@selector(showSharingSettings:) key:@"" to:item.submenu target:session];
            if(!session.windowsGuest)[self add:VIMLocalized(@"menu.remote-login", @"Remote Login…") action:@selector(showSSHSettings:) key:@"" to:item.submenu target:session];
        }
    }
}
- (void)menuNeedsUpdate:(NSMenu *)menu {
    // Context changes rebuild the menus before tracking. Replacing every menu
    // while AppKit sizes a tracked submenu leaves stale blank section space.
    VIMSession *session=self.session;
    for(NSMenuItem *item in menu.itemArray) {
        if(session&&(item.target==session||(item.target==nil&&item.action&&[session respondsToSelector:item.action])))
            item.enabled=[session validateMenuItem:item];
        else if(item.target==self.library&&[self.library respondsToSelector:@selector(validateMenuItem:)])
            item.enabled=[(id<NSMenuItemValidation>)self.library validateMenuItem:item];
    }
}
- (void)menuWillOpen:(NSMenu *)menu {[self.session releaseGuestKeys];}
- (void)setDensity:(NSMenuItem *)sender {[self.library setDensityFromMenu:sender];[self contextChanged:nil];}
- (void)arrange:(NSMenuItem *)sender {[self.library arrangeFromMenu:sender];[self contextChanged:nil];}
- (BOOL)validateMenuItem:(NSMenuItem *)item {
    if(item.action==@selector(toggleCompactToolbar:)){item.state=VIMCompactToolbarEnabled()?NSControlStateValueOn:NSControlStateValueOff;return YES;}
    if(item.action==@selector(toggleToolbarShown:)){item.title=self.activeWindow.toolbar.visible?VIMLocalized(@"menu.hide-toolbar", @"Hide Toolbar"):VIMLocalized(@"menu.show-toolbar", @"Show Toolbar");return self.activeWindow.toolbar!=nil;}
    if(item.action==@selector(setDensity:)||item.action==@selector(arrange:))return self.activeWindow==self.library.view.window;
    return YES;
}
@end
