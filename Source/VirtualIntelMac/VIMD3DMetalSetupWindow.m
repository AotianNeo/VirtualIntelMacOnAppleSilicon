#import "VIMD3DMetalSetupWindow.h"
#import "VIMD3DMetalManager.h"
#import "VIMD3DMetalAppleDownloader.h"
#import "VIMD3DMetalPartialZipDownloader.h"
#import "VIMAlerts.h"
#import "VIMLocalization.h"
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>

typedef NS_ENUM(NSInteger, VIMD3DMetalBadgeState) {
    VIMD3DMetalBadgeNeutral = 0,
    VIMD3DMetalBadgePass,
    VIMD3DMetalBadgeWarn,
    VIMD3DMetalBadgeFail
};

@interface VIMD3DMetalStatusRow : NSView
@property(nonatomic, strong) NSImageView *iconView;
@property(nonatomic, strong) NSTextField *titleLabel;
@property(nonatomic, strong) NSTextField *valueLabel;
- (instancetype)initWithTitle:(NSString *)title;
- (void)setBadgeState:(VIMD3DMetalBadgeState)state detail:(NSString *)detail toolTip:(nullable NSString *)toolTip;
@end

@implementation VIMD3DMetalStatusRow
- (instancetype)initWithTitle:(NSString *)title {
    if ((self = [super initWithFrame:NSZeroRect])) {
        self.translatesAutoresizingMaskIntoConstraints = NO;

        self.iconView = [NSImageView new];
        self.iconView.translatesAutoresizingMaskIntoConstraints = NO;
        self.iconView.symbolConfiguration = [NSImageSymbolConfiguration configurationWithPointSize:14 weight:NSFontWeightMedium];

        self.titleLabel = [NSTextField labelWithString:title];
        self.titleLabel.font = [NSFont systemFontOfSize:12.5 weight:NSFontWeightMedium];
        self.titleLabel.textColor = NSColor.labelColor;
        self.titleLabel.translatesAutoresizingMaskIntoConstraints = NO;
        [self.titleLabel setContentHuggingPriority:NSLayoutPriorityRequired forOrientation:NSLayoutConstraintOrientationHorizontal];
        [self.titleLabel setContentCompressionResistancePriority:NSLayoutPriorityRequired forOrientation:NSLayoutConstraintOrientationHorizontal];

        self.valueLabel = [NSTextField wrappingLabelWithString:@""];
        self.valueLabel.font = [NSFont systemFontOfSize:12];
        self.valueLabel.textColor = NSColor.secondaryLabelColor;
        self.valueLabel.lineBreakMode = NSLineBreakByTruncatingMiddle;
        self.valueLabel.maximumNumberOfLines = 2;
        self.valueLabel.translatesAutoresizingMaskIntoConstraints = NO;
        [self.valueLabel setContentCompressionResistancePriority:NSLayoutPriorityDefaultLow forOrientation:NSLayoutConstraintOrientationHorizontal];

        [self addSubview:self.iconView];
        [self addSubview:self.titleLabel];
        [self addSubview:self.valueLabel];

        [NSLayoutConstraint activateConstraints:@[
            [self.iconView.leadingAnchor constraintEqualToAnchor:self.leadingAnchor],
            [self.iconView.topAnchor constraintEqualToAnchor:self.topAnchor constant:2],
            [self.iconView.widthAnchor constraintEqualToConstant:18],
            [self.iconView.heightAnchor constraintEqualToConstant:18],

            [self.titleLabel.leadingAnchor constraintEqualToAnchor:self.iconView.trailingAnchor constant:8],
            [self.titleLabel.topAnchor constraintEqualToAnchor:self.topAnchor constant:2],
            [self.titleLabel.widthAnchor constraintEqualToConstant:112],

            [self.valueLabel.leadingAnchor constraintEqualToAnchor:self.titleLabel.trailingAnchor constant:10],
            [self.valueLabel.trailingAnchor constraintEqualToAnchor:self.trailingAnchor],
            [self.valueLabel.topAnchor constraintEqualToAnchor:self.topAnchor constant:2],
            [self.valueLabel.bottomAnchor constraintEqualToAnchor:self.bottomAnchor constant:-2],
            [self.heightAnchor constraintGreaterThanOrEqualToConstant:22]
        ]];
    }
    return self;
}

- (void)setBadgeState:(VIMD3DMetalBadgeState)state detail:(NSString *)detail toolTip:(nullable NSString *)toolTip {
    NSString *symbolName = @"circle.dashed";
    NSColor *tint = NSColor.tertiaryLabelColor;
    NSColor *textColor = NSColor.secondaryLabelColor;
    switch (state) {
        case VIMD3DMetalBadgePass:
            symbolName = @"checkmark.circle.fill";
            tint = NSColor.systemGreenColor;
            textColor = NSColor.labelColor;
            break;
        case VIMD3DMetalBadgeWarn:
            symbolName = @"exclamationmark.triangle.fill";
            tint = NSColor.systemOrangeColor;
            textColor = NSColor.labelColor;
            break;
        case VIMD3DMetalBadgeFail:
            symbolName = @"xmark.circle.fill";
            tint = NSColor.systemRedColor;
            textColor = NSColor.systemRedColor;
            break;
        case VIMD3DMetalBadgeNeutral:
            break;
    }
    self.iconView.image = [NSImage imageWithSystemSymbolName:symbolName accessibilityDescription:nil];
    self.iconView.contentTintColor = tint;
    self.valueLabel.stringValue = detail ?: @"";
    self.valueLabel.textColor = textColor;
    self.valueLabel.toolTip = toolTip;
}
@end

static VIMD3DMetalSetupWindow *gSharedSetupWindow = nil;

@interface VIMD3DMetalSetupWindow () <NSWindowDelegate>
@property(nonatomic, copy, nullable) void (^completionHandler)(void);

// Status checklist
@property(nonatomic, strong) VIMD3DMetalStatusRow *pathRow;
@property(nonatomic, strong) VIMD3DMetalStatusRow *versionRow;
@property(nonatomic, strong) VIMD3DMetalStatusRow *slicesRow;
@property(nonatomic, strong) VIMD3DMetalStatusRow *minOSRow;
@property(nonatomic, strong) VIMD3DMetalStatusRow *selfTestRow;
@property(nonatomic, strong) NSTextField *diagnosticLabel;

// Acquisition tabs
@property(nonatomic, strong) NSTabView *acquisitionTabs;

// Tab 1: Apple Developer Official GPTK Downloader
@property(nonatomic, strong) NSButton *inAppAppleDownloadButton;
@property(nonatomic, strong) NSButton *openAppleBrowserButton;
@property(nonatomic, strong) NSButton *watchDownloadsCheckbox;
@property(nonatomic, strong) NSTextField *watchDownloadsStatusLabel;
@property(nonatomic, strong, nullable) VIMD3DMetalAppleDownloader *activeAppleDownloader;
@property(nonatomic, strong, nullable) VIMD3DMetalDownloadsWatcher *downloadsWatcher;

// Tab 2: Partial ZIP Downloader
@property(nonatomic, strong) NSTextField *partialZipURLField;
@property(nonatomic, strong) NSButton *partialZipDownloadButton;
@property(nonatomic, strong) NSButton *crossoverFeedButton;
@property(nonatomic, strong) NSButton *partialZipCancelButton;
@property(nonatomic, strong) NSProgressIndicator *partialZipProgressBar;
@property(nonatomic, strong) NSTextField *partialZipStatusLabel;
@property(nonatomic, strong, nullable) VIMD3DMetalPartialZipDownloader *activePartialZipDownloader;
@property(nonatomic, strong, nullable) NSURLSessionDataTask *activeAppcastTask;
@property(nonatomic, assign) uint64_t appcastGeneration;
@property(nonatomic, strong, nullable) NSURL *deferredDetectedDMGURL;

// Tab 3: Local Import & Detection
@property(nonatomic, strong) NSButton *importDMGButton;
@property(nonatomic, strong) NSButton *chooseFrameworkButton;
@property(nonatomic, strong) NSButton *autoDetectButton;

// Global footer controls
@property(nonatomic, strong) NSButton *selfTestButton;
@property(nonatomic, strong) NSButton *removeButton;
@property(nonatomic, strong) NSButton *closeButton;
@property(nonatomic, strong) NSProgressIndicator *spinner;
@property(nonatomic, strong) NSTextField *footerStatusLabel;

@property(nonatomic, strong, nullable) VIMD3DMetalValidationResult *lastValidation;
@property(nonatomic, strong, nullable) VIMD3DMetalSelfTestResult *lastSelfTest;
@property(nonatomic, assign) BOOL busy;
@end

@implementation VIMD3DMetalSetupWindow

+ (void)showFromWindow:(nullable NSWindow *)parentWindow {
    [self showFromWindow:parentWindow completion:nil];
}

+ (void)showFromWindow:(nullable NSWindow *)parentWindow completion:(nullable void (^)(void))completion {
    if (!gSharedSetupWindow) {
        gSharedSetupWindow = [[self alloc] init];
    }
    gSharedSetupWindow.completionHandler = completion;
    [gSharedSetupWindow refreshStatus];
    if (gSharedSetupWindow.window.miniaturized) {
        [gSharedSetupWindow.window deminiaturize:nil];
    }
    if (parentWindow && !gSharedSetupWindow.window.visible) {
        NSRect pf = parentWindow.frame;
        NSRect wf = gSharedSetupWindow.window.frame;
        wf.origin.x = round(NSMidX(pf) - NSWidth(wf) * 0.5);
        wf.origin.y = round(NSMidY(pf) - NSHeight(wf) * 0.5);
        [gSharedSetupWindow.window setFrame:wf display:NO];
    }
    [gSharedSetupWindow showWindow:nil];
    [gSharedSetupWindow.window makeKeyAndOrderFront:nil];
}

- (instancetype)init {
    NSWindow *window = [[NSWindow alloc] initWithContentRect:NSMakeRect(0, 0, 640, 620)
                                                   styleMask:NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskResizable
                                                     backing:NSBackingStoreBuffered
                                                       defer:NO];
    if ((self = [super initWithWindow:window])) {
        window.releasedWhenClosed = NO;
        window.delegate = self;
        window.windowController = self;
        window.minSize = NSMakeSize(600, 580);
        window.title = VIMLocalized(@"d3dmetal.setup.window-title", @"Apple D3DMetal Setup");
        window.tabbingMode = NSWindowTabbingModeDisallowed;
        window.collectionBehavior = NSWindowCollectionBehaviorFullScreenNone;

        [self buildUI];
        [NSNotificationCenter.defaultCenter addObserver:self
                                               selector:@selector(configurationDidChange:)
                                                   name:VIMD3DMetalConfigurationChangedNotification
                                                 object:nil];
        [self refreshStatus];
        [window center];
    }
    return self;
}

- (void)dealloc {
    [self.downloadsWatcher stopWatching];
    [self.activePartialZipDownloader cancel];
    [self.activeAppcastTask cancel];
    [NSNotificationCenter.defaultCenter removeObserver:self];
}

- (void)buildUI {
    NSView *content = self.window.contentView;

    // 1. Header
    NSImage *headerSymbol = [NSImage imageWithSystemSymbolName:@"cube.transparent.fill" accessibilityDescription:nil];
    NSImageView *headerIcon = [NSImageView imageViewWithImage:headerSymbol];
    headerIcon.symbolConfiguration = [NSImageSymbolConfiguration configurationWithPointSize:28 weight:NSFontWeightRegular];
    headerIcon.contentTintColor = NSColor.controlAccentColor;
    headerIcon.translatesAutoresizingMaskIntoConstraints = NO;
    [headerIcon.widthAnchor constraintEqualToConstant:36].active = YES;
    [headerIcon.heightAnchor constraintEqualToConstant:36].active = YES;

    NSTextField *titleLabel = [NSTextField labelWithString:VIMLocalized(@"d3dmetal.setup.header-title", @"Apple D3DMetal")];
    titleLabel.font = [NSFont systemFontOfSize:16 weight:NSFontWeightSemibold];
    NSTextField *subtitleLabel = [NSTextField wrappingLabelWithString:VIMLocalized(@"d3dmetal.setup.header-subtitle", @"Optional Apple DirectX backend for macOS 27+.")];
    subtitleLabel.font = [NSFont systemFontOfSize:12];
    subtitleLabel.textColor = NSColor.secondaryLabelColor;

    NSStackView *headerText = [NSStackView stackViewWithViews:@[titleLabel, subtitleLabel]];
    headerText.orientation = NSUserInterfaceLayoutOrientationVertical;
    headerText.alignment = NSLayoutAttributeLeading;
    headerText.spacing = 3;

    NSStackView *headerRow = [NSStackView stackViewWithViews:@[headerIcon, headerText]];
    headerRow.spacing = 12;
    headerRow.alignment = NSLayoutAttributeTop;
    headerRow.translatesAutoresizingMaskIntoConstraints = NO;

    // 2. License & Minimum Version Notice Banner
    NSBox *bannerBox = [NSBox new];
    bannerBox.boxType = NSBoxCustom;
    bannerBox.cornerRadius = 8;
    bannerBox.borderWidth = 0.75;
    bannerBox.borderColor = NSColor.separatorColor;
    bannerBox.fillColor = NSColor.controlBackgroundColor;
    bannerBox.contentViewMargins = NSMakeSize(12, 9);
    bannerBox.translatesAutoresizingMaskIntoConstraints = NO;

    NSImageView *infoIcon = [NSImageView imageViewWithImage:[NSImage imageWithSystemSymbolName:@"info.circle.fill" accessibilityDescription:nil]];
    infoIcon.symbolConfiguration = [NSImageSymbolConfiguration configurationWithPointSize:14 weight:NSFontWeightMedium];
    infoIcon.contentTintColor = NSColor.systemBlueColor;
    [infoIcon.widthAnchor constraintEqualToConstant:18].active = YES;
    [infoIcon.heightAnchor constraintEqualToConstant:18].active = YES;

    NSTextField *bannerText = [NSTextField wrappingLabelWithString:VIMLocalized(@"d3dmetal.setup.license-banner", @"Requires native ARM64 D3DMetal 4.0 beta 4 or later, provided separately by you under Apple’s license.")];
    bannerText.font = [NSFont systemFontOfSize:11.5];
    bannerText.textColor = NSColor.secondaryLabelColor;

    NSStackView *bannerStack = [NSStackView stackViewWithViews:@[infoIcon, bannerText]];
    bannerStack.spacing = 8;
    bannerStack.alignment = NSLayoutAttributeTop;
    bannerStack.translatesAutoresizingMaskIntoConstraints = NO;
    [bannerBox.contentView addSubview:bannerStack];
    [NSLayoutConstraint activateConstraints:@[
        [bannerStack.leadingAnchor constraintEqualToAnchor:bannerBox.contentView.leadingAnchor],
        [bannerStack.trailingAnchor constraintEqualToAnchor:bannerBox.contentView.trailingAnchor],
        [bannerStack.topAnchor constraintEqualToAnchor:bannerBox.contentView.topAnchor],
        [bannerStack.bottomAnchor constraintEqualToAnchor:bannerBox.contentView.bottomAnchor]
    ]];

    // 3. Structured Status Checklist Card
    NSBox *statusBox = [NSBox new];
    statusBox.boxType = NSBoxCustom;
    statusBox.cornerRadius = 8;
    statusBox.borderWidth = 0.75;
    statusBox.borderColor = NSColor.separatorColor;
    statusBox.fillColor = NSColor.controlBackgroundColor;
    statusBox.contentViewMargins = NSMakeSize(14, 10);
    statusBox.translatesAutoresizingMaskIntoConstraints = NO;

    NSTextField *checklistHeading = [NSTextField labelWithString:VIMLocalized(@"d3dmetal.setup.checklist-heading", @"Status")];
    checklistHeading.font = [NSFont systemFontOfSize:12.5 weight:NSFontWeightSemibold];
    checklistHeading.textColor = NSColor.labelColor;

    self.pathRow = [[VIMD3DMetalStatusRow alloc] initWithTitle:VIMLocalized(@"d3dmetal.setup.row.path", @"Framework:")];
    self.versionRow = [[VIMD3DMetalStatusRow alloc] initWithTitle:VIMLocalized(@"d3dmetal.setup.row.version", @"Version:")];
    self.slicesRow = [[VIMD3DMetalStatusRow alloc] initWithTitle:VIMLocalized(@"d3dmetal.setup.row.arm64", @"Architecture:")];
    self.minOSRow = [[VIMD3DMetalStatusRow alloc] initWithTitle:VIMLocalized(@"d3dmetal.setup.row.minos", @"macOS:")];
    self.selfTestRow = [[VIMD3DMetalStatusRow alloc] initWithTitle:VIMLocalized(@"d3dmetal.setup.row.selftest", @"Self-Test:")];

    self.diagnosticLabel = [NSTextField wrappingLabelWithString:@""];
    self.diagnosticLabel.font = [NSFont systemFontOfSize:11.5];
    self.diagnosticLabel.textColor = NSColor.systemRedColor;
    self.diagnosticLabel.hidden = YES;

    NSStackView *statusStack = [NSStackView stackViewWithViews:@[
        checklistHeading,
        self.pathRow,
        self.versionRow,
        self.slicesRow,
        self.minOSRow,
        self.selfTestRow,
        self.diagnosticLabel
    ]];
    statusStack.orientation = NSUserInterfaceLayoutOrientationVertical;
    statusStack.alignment = NSLayoutAttributeLeading;
    statusStack.spacing = 6;
    statusStack.translatesAutoresizingMaskIntoConstraints = NO;
    [statusBox.contentView addSubview:statusStack];

    NSMutableArray<NSLayoutConstraint *> *statusConstraints = [NSMutableArray arrayWithArray:@[
        [statusStack.leadingAnchor constraintEqualToAnchor:statusBox.contentView.leadingAnchor],
        [statusStack.trailingAnchor constraintEqualToAnchor:statusBox.contentView.trailingAnchor],
        [statusStack.topAnchor constraintEqualToAnchor:statusBox.contentView.topAnchor],
        [statusStack.bottomAnchor constraintEqualToAnchor:statusBox.contentView.bottomAnchor],
        [self.diagnosticLabel.widthAnchor constraintEqualToAnchor:statusStack.widthAnchor]
    ]];
    for (VIMD3DMetalStatusRow *row in @[self.pathRow, self.versionRow, self.slicesRow, self.minOSRow, self.selfTestRow]) {
        [statusConstraints addObject:[row.widthAnchor constraintEqualToAnchor:statusStack.widthAnchor]];
    }
    [NSLayoutConstraint activateConstraints:statusConstraints];

    // 4. Three Acquisition Paths in a clean NSTabView
    self.acquisitionTabs = [NSTabView new];
    self.acquisitionTabs.translatesAutoresizingMaskIntoConstraints = NO;

    [self.acquisitionTabs addTabViewItem:[self buildAppleDeveloperTab]];
    [self.acquisitionTabs addTabViewItem:[self buildPartialZipTab]];
    [self.acquisitionTabs addTabViewItem:[self buildLocalImportTab]];

    // 5. Global management row (Self-Test + Remove)
    self.selfTestButton = [NSButton buttonWithTitle:VIMLocalized(@"d3dmetal.setup.run-selftest", @"Run Self-Test") target:self action:@selector(runSelfTest:)];
    self.removeButton = [NSButton buttonWithTitle:VIMLocalized(@"d3dmetal.setup.remove", @"Remove") target:self action:@selector(removeConfiguration:)];
    NSStackView *manageRow = [NSStackView stackViewWithViews:@[self.selfTestButton, self.removeButton]];
    manageRow.spacing = 8;
    manageRow.alignment = NSLayoutAttributeCenterY;
    manageRow.translatesAutoresizingMaskIntoConstraints = NO;

    // 6. Footer Status + Done
    self.spinner = [NSProgressIndicator new];
    self.spinner.style = NSProgressIndicatorStyleSpinning;
    self.spinner.controlSize = NSControlSizeSmall;
    self.spinner.displayedWhenStopped = NO;
    self.spinner.translatesAutoresizingMaskIntoConstraints = NO;

    self.footerStatusLabel = [NSTextField wrappingLabelWithString:@""];
    self.footerStatusLabel.font = [NSFont systemFontOfSize:11.5];
    self.footerStatusLabel.textColor = NSColor.secondaryLabelColor;
    self.footerStatusLabel.translatesAutoresizingMaskIntoConstraints = NO;

    self.closeButton = [NSButton buttonWithTitle:VIMLocalized(@"d3dmetal.setup.done", @"Done") target:self action:@selector(closeWindow:)];
    self.closeButton.keyEquivalent = @"\r";

    NSStackView *footerLeft = [NSStackView stackViewWithViews:@[self.spinner, self.footerStatusLabel]];
    footerLeft.spacing = 8;
    footerLeft.alignment = NSLayoutAttributeCenterY;
    [footerLeft setContentCompressionResistancePriority:NSLayoutPriorityDefaultLow forOrientation:NSLayoutConstraintOrientationHorizontal];

    NSView *footerSpacer = [NSView new];
    [footerSpacer setContentHuggingPriority:1 forOrientation:NSLayoutConstraintOrientationHorizontal];

    NSStackView *footerRow = [NSStackView stackViewWithViews:@[footerLeft, footerSpacer, self.closeButton]];
    footerRow.spacing = 12;
    footerRow.alignment = NSLayoutAttributeCenterY;
    footerRow.translatesAutoresizingMaskIntoConstraints = NO;

    NSBox *separator = [NSBox new];
    separator.boxType = NSBoxSeparator;
    separator.translatesAutoresizingMaskIntoConstraints = NO;

    for (NSView *sub in @[headerRow, bannerBox, statusBox, self.acquisitionTabs, manageRow, separator, footerRow]) {
        [content addSubview:sub];
    }

    [NSLayoutConstraint activateConstraints:@[
        [headerRow.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:20],
        [headerRow.trailingAnchor constraintEqualToAnchor:content.trailingAnchor constant:-20],
        [headerRow.topAnchor constraintEqualToAnchor:content.topAnchor constant:16],

        [bannerBox.leadingAnchor constraintEqualToAnchor:headerRow.leadingAnchor],
        [bannerBox.trailingAnchor constraintEqualToAnchor:headerRow.trailingAnchor],
        [bannerBox.topAnchor constraintEqualToAnchor:headerRow.bottomAnchor constant:10],

        [statusBox.leadingAnchor constraintEqualToAnchor:headerRow.leadingAnchor],
        [statusBox.trailingAnchor constraintEqualToAnchor:headerRow.trailingAnchor],
        [statusBox.topAnchor constraintEqualToAnchor:bannerBox.bottomAnchor constant:10],

        [self.acquisitionTabs.leadingAnchor constraintEqualToAnchor:headerRow.leadingAnchor],
        [self.acquisitionTabs.trailingAnchor constraintEqualToAnchor:headerRow.trailingAnchor],
        [self.acquisitionTabs.topAnchor constraintEqualToAnchor:statusBox.bottomAnchor constant:12],
        [self.acquisitionTabs.heightAnchor constraintGreaterThanOrEqualToConstant:156],

        [manageRow.leadingAnchor constraintEqualToAnchor:headerRow.leadingAnchor],
        [manageRow.topAnchor constraintEqualToAnchor:self.acquisitionTabs.bottomAnchor constant:10],

        [separator.leadingAnchor constraintEqualToAnchor:headerRow.leadingAnchor],
        [separator.trailingAnchor constraintEqualToAnchor:headerRow.trailingAnchor],
        [separator.topAnchor constraintGreaterThanOrEqualToAnchor:manageRow.bottomAnchor constant:10],
        [separator.bottomAnchor constraintEqualToAnchor:footerRow.topAnchor constant:-10],

        [footerRow.leadingAnchor constraintEqualToAnchor:headerRow.leadingAnchor],
        [footerRow.trailingAnchor constraintEqualToAnchor:headerRow.trailingAnchor],
        [footerRow.bottomAnchor constraintEqualToAnchor:content.bottomAnchor constant:-14]
    ]];
}

- (NSTabViewItem *)buildAppleDeveloperTab {
    NSTabViewItem *tab = [[NSTabViewItem alloc] initWithIdentifier:@"apple-developer"];
    tab.label = VIMLocalized(@"d3dmetal.setup.tab.apple", @"Apple Developer");

    NSView *view = [NSView new];
    NSTextField *desc = [NSTextField wrappingLabelWithString:VIMLocalized(@"d3dmetal.setup.apple.desc", @"Download Apple’s official “Evaluation environment for Windows games 4.0 beta 4+” DMG directly using your Apple Account, or open it in your browser while watching ~/Downloads.")];
    desc.font = [NSFont systemFontOfSize:11.5];
    desc.textColor = NSColor.secondaryLabelColor;

    self.inAppAppleDownloadButton = [NSButton buttonWithTitle:VIMLocalized(@"d3dmetal.setup.apple.in-app-button", @"Sign In & Download (In-App)…")
                                                       target:self
                                                       action:@selector(openInAppAppleDownloader:)];
    self.inAppAppleDownloadButton.bezelStyle = NSBezelStyleRounded;
    self.inAppAppleDownloadButton.image = [NSImage imageWithSystemSymbolName:@"arrow.down.circle.fill" accessibilityDescription:nil];
    self.inAppAppleDownloadButton.imagePosition = NSImageLeading;

    self.openAppleBrowserButton = [NSButton buttonWithTitle:VIMLocalized(@"d3dmetal.setup.apple.browser-button", @"Open in Browser…")
                                                     target:self
                                                     action:@selector(openAppleDeveloperDownloads:)];
    self.openAppleBrowserButton.image = [NSImage imageWithSystemSymbolName:@"arrow.up.right.square" accessibilityDescription:nil];
    self.openAppleBrowserButton.imagePosition = NSImageLeading;

    NSStackView *btnRow = [NSStackView stackViewWithViews:@[self.inAppAppleDownloadButton, self.openAppleBrowserButton]];
    btnRow.spacing = 8;

    self.watchDownloadsCheckbox = [NSButton checkboxWithTitle:VIMLocalized(@"d3dmetal.setup.apple.watch-downloads", @"Watch ~/Downloads for completed GPTK DMG and import automatically")
                                                       target:self
                                                       action:@selector(toggleWatchDownloads:)];
    self.watchDownloadsCheckbox.state = NSControlStateValueOff;

    self.watchDownloadsStatusLabel = [NSTextField wrappingLabelWithString:@""];
    self.watchDownloadsStatusLabel.font = [NSFont systemFontOfSize:11];
    self.watchDownloadsStatusLabel.textColor = NSColor.secondaryLabelColor;

    NSStackView *col = [NSStackView stackViewWithViews:@[desc, btnRow, self.watchDownloadsCheckbox, self.watchDownloadsStatusLabel]];
    col.orientation = NSUserInterfaceLayoutOrientationVertical;
    col.alignment = NSLayoutAttributeLeading;
    col.spacing = 8;
    col.translatesAutoresizingMaskIntoConstraints = NO;
    [view addSubview:col];
    [NSLayoutConstraint activateConstraints:@[
        [col.leadingAnchor constraintEqualToAnchor:view.leadingAnchor constant:12],
        [col.trailingAnchor constraintEqualToAnchor:view.trailingAnchor constant:-12],
        [col.topAnchor constraintEqualToAnchor:view.topAnchor constant:10],
        [col.bottomAnchor constraintLessThanOrEqualToAnchor:view.bottomAnchor constant:-10],
        [desc.widthAnchor constraintEqualToAnchor:col.widthAnchor],
        [self.watchDownloadsStatusLabel.widthAnchor constraintEqualToAnchor:col.widthAnchor],
    ]];

    tab.view = view;
    return tab;
}

- (NSTabViewItem *)buildPartialZipTab {
    NSTabViewItem *tab = [[NSTabViewItem alloc] initWithIdentifier:@"partial-zip"];
    tab.label = VIMLocalized(@"d3dmetal.setup.tab.partial-zip", @"Partial ZIP");

    NSView *view = [NSView new];
    NSTextField *desc = [NSTextField wrappingLabelWithString:VIMLocalized(@"d3dmetal.setup.pzip.desc", @"Uses HTTP Range requests to probe version/ARM64 compatibility in a few hundred KB and extract only D3DMetal.framework from a remote .zip archive.")];
    desc.font = [NSFont systemFontOfSize:11.5];
    desc.textColor = NSColor.secondaryLabelColor;

    self.partialZipURLField = [NSTextField textFieldWithString:@""];
    self.partialZipURLField.placeholderString = @"https://example.com/archive-with-D3DMetal.zip";
    self.partialZipURLField.font = [NSFont systemFontOfSize:12];
    self.partialZipURLField.translatesAutoresizingMaskIntoConstraints = NO;

    self.partialZipDownloadButton = [NSButton buttonWithTitle:VIMLocalized(@"d3dmetal.setup.pzip.download-button", @"Download & Extract")
                                                       target:self
                                                       action:@selector(startPartialZipDownload:)];
    self.partialZipDownloadButton.bezelStyle = NSBezelStyleRounded;

    self.crossoverFeedButton = [NSButton buttonWithTitle:VIMLocalized(@"d3dmetal.setup.pzip.crossover-feed-button", @"Check CrossOver Official Feed")
                                                  target:self
                                                  action:@selector(checkCrossOverOfficialFeed:)];
    self.crossoverFeedButton.bezelStyle = NSBezelStyleRounded;

    self.partialZipCancelButton = [NSButton buttonWithTitle:VIMLocalized(@"common.cancel", @"Cancel")
                                                     target:self
                                                     action:@selector(cancelPartialZipOperation:)];
    self.partialZipCancelButton.bezelStyle = NSBezelStyleRounded;
    self.partialZipCancelButton.hidden = YES;

    NSStackView *btnRow = [NSStackView stackViewWithViews:@[self.partialZipDownloadButton, self.crossoverFeedButton, self.partialZipCancelButton]];
    btnRow.spacing = 8;

    self.partialZipProgressBar = [NSProgressIndicator new];
    self.partialZipProgressBar.style = NSProgressIndicatorStyleBar;
    self.partialZipProgressBar.minValue = 0.0;
    self.partialZipProgressBar.maxValue = 1.0;
    self.partialZipProgressBar.hidden = YES;
    self.partialZipProgressBar.translatesAutoresizingMaskIntoConstraints = NO;

    self.partialZipStatusLabel = [NSTextField wrappingLabelWithString:@""];
    self.partialZipStatusLabel.font = [NSFont systemFontOfSize:11];
    self.partialZipStatusLabel.textColor = NSColor.secondaryLabelColor;

    NSStackView *col = [NSStackView stackViewWithViews:@[desc, self.partialZipURLField, btnRow, self.partialZipProgressBar, self.partialZipStatusLabel]];
    col.orientation = NSUserInterfaceLayoutOrientationVertical;
    col.alignment = NSLayoutAttributeLeading;
    col.spacing = 7;
    col.translatesAutoresizingMaskIntoConstraints = NO;
    [view addSubview:col];
    [NSLayoutConstraint activateConstraints:@[
        [col.leadingAnchor constraintEqualToAnchor:view.leadingAnchor constant:12],
        [col.trailingAnchor constraintEqualToAnchor:view.trailingAnchor constant:-12],
        [col.topAnchor constraintEqualToAnchor:view.topAnchor constant:10],
        [col.bottomAnchor constraintLessThanOrEqualToAnchor:view.bottomAnchor constant:-10],
        [desc.widthAnchor constraintEqualToAnchor:col.widthAnchor],
        [self.partialZipURLField.widthAnchor constraintEqualToAnchor:col.widthAnchor],
        [self.partialZipProgressBar.widthAnchor constraintEqualToAnchor:col.widthAnchor],
        [self.partialZipStatusLabel.widthAnchor constraintEqualToAnchor:col.widthAnchor],
    ]];

    tab.view = view;
    return tab;
}

- (NSTabViewItem *)buildLocalImportTab {
    NSTabViewItem *tab = [[NSTabViewItem alloc] initWithIdentifier:@"local-import"];
    tab.label = VIMLocalized(@"d3dmetal.setup.tab.local", @"Local Import");

    NSView *view = [NSView new];
    NSTextField *desc = [NSTextField wrappingLabelWithString:VIMLocalized(@"d3dmetal.setup.local.desc", @"Import a downloaded Apple GPTK .dmg (including nested Game Porting Toolkit DMGs), pick an existing D3DMetal.framework bundle, or scan standard local apps.")];
    desc.font = [NSFont systemFontOfSize:11.5];
    desc.textColor = NSColor.secondaryLabelColor;

    self.importDMGButton = [NSButton buttonWithTitle:VIMLocalized(@"d3dmetal.setup.import-dmg", @"Import DMG…")
                                              target:self
                                              action:@selector(importFromDMG:)];
    self.importDMGButton.bezelStyle = NSBezelStyleRounded;
    self.chooseFrameworkButton = [NSButton buttonWithTitle:VIMLocalized(@"d3dmetal.setup.choose-framework", @"Choose Framework…")
                                                    target:self
                                                    action:@selector(chooseFramework:)];
    self.autoDetectButton = [NSButton buttonWithTitle:VIMLocalized(@"d3dmetal.setup.auto-detect", @"Auto-Detect")
                                               target:self
                                               action:@selector(autoDetect:)];

    NSStackView *btnRow = [NSStackView stackViewWithViews:@[self.importDMGButton, self.chooseFrameworkButton, self.autoDetectButton]];
    btnRow.spacing = 8;

    NSStackView *col = [NSStackView stackViewWithViews:@[desc, btnRow]];
    col.orientation = NSUserInterfaceLayoutOrientationVertical;
    col.alignment = NSLayoutAttributeLeading;
    col.spacing = 10;
    col.translatesAutoresizingMaskIntoConstraints = NO;
    [view addSubview:col];
    [NSLayoutConstraint activateConstraints:@[
        [col.leadingAnchor constraintEqualToAnchor:view.leadingAnchor constant:12],
        [col.trailingAnchor constraintEqualToAnchor:view.trailingAnchor constant:-12],
        [col.topAnchor constraintEqualToAnchor:view.topAnchor constant:12],
        [col.bottomAnchor constraintLessThanOrEqualToAnchor:view.bottomAnchor constant:-10],
        [desc.widthAnchor constraintEqualToAnchor:col.widthAnchor],
    ]];

    tab.view = view;
    return tab;
}

#pragma mark - State & Rendering

- (void)configurationDidChange:(NSNotification *)notification {
    (void)notification;
    if (!self.busy) {
        [self refreshStatus];
    }
}

- (void)windowWillClose:(NSNotification *)notification {
    (void)notification;
    [self.downloadsWatcher stopWatching];
    self.deferredDetectedDMGURL = nil;
    self.watchDownloadsCheckbox.state = NSControlStateValueOff;
    self.watchDownloadsStatusLabel.stringValue = @"";
    [self cancelPartialZipOperation:nil];
    if (self.activeAppleDownloader) {
        [self.activeAppleDownloader closeSheet:nil];
        self.activeAppleDownloader = nil;
    }
    if (self.completionHandler) {
        void (^cb)(void) = self.completionHandler;
        self.completionHandler = nil;
        cb();
    }
}

- (void)setBusyState:(BOOL)busy message:(nullable NSString *)message drainDeferred:(BOOL)drainDeferred {
    self.busy = busy;
    if (busy) {
        [self.spinner startAnimation:nil];
        self.footerStatusLabel.stringValue = message ?: @"";
    } else {
        [self.spinner stopAnimation:nil];
        if (message.length) self.footerStatusLabel.stringValue = message;
    }
    [self updateButtons];
    if (!busy && drainDeferred && self.deferredDetectedDMGURL && self.window.visible) {
        NSURL *queuedURL = self.deferredDetectedDMGURL;
        self.deferredDetectedDMGURL = nil;
        self.watchDownloadsStatusLabel.stringValue = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.setup.apple.watch-detected", @"Detected %@ — importing…"), queuedURL.lastPathComponent];
        [self performDMGImportFromURL:queuedURL];
    }
}

- (void)setBusyState:(BOOL)busy message:(nullable NSString *)message {
    [self setBusyState:busy message:message drainDeferred:!busy];
}

- (void)updateButtons {
    BOOL hasConfigured = [VIMD3DMetalManager configuredFrameworkPath].length > 0
        || [NSFileManager.defaultManager fileExistsAtPath:[VIMD3DMetalManager managedFrameworkURL].path];
    self.inAppAppleDownloadButton.enabled = !self.busy;
    self.openAppleBrowserButton.enabled = !self.busy;
    self.watchDownloadsCheckbox.enabled = !self.busy;
    self.partialZipURLField.enabled = !self.busy;
    self.partialZipDownloadButton.enabled = !self.busy;
    self.crossoverFeedButton.enabled = !self.busy;
    self.partialZipCancelButton.hidden = !(self.activePartialZipDownloader != nil || self.activeAppcastTask != nil);
    self.importDMGButton.enabled = !self.busy;
    self.chooseFrameworkButton.enabled = !self.busy;
    self.autoDetectButton.enabled = !self.busy;
    self.selfTestButton.enabled = !self.busy && self.lastValidation.valid;
    self.removeButton.enabled = !self.busy && hasConfigured;
    self.closeButton.enabled = !self.busy;
}

- (void)refreshStatus {
    NSString *configuredPath = [VIMD3DMetalManager configuredFrameworkPath];
    if (self.lastSelfTest && ![self.lastSelfTest.frameworkPath isEqualToString:configuredPath ?: @""]) {
        self.lastSelfTest = nil;
    }

    VIMD3DMetalValidationResult *v = [VIMD3DMetalManager validateFrameworkAtPath:configuredPath];
    self.lastValidation = v;

    if (!configuredPath.length) {
        [self.pathRow setBadgeState:VIMD3DMetalBadgeNeutral
                             detail:VIMLocalized(@"d3dmetal.setup.status.not-configured", @"Not configured")
                            toolTip:nil];
        [self.versionRow setBadgeState:VIMD3DMetalBadgeNeutral
                                detail:VIMLocalized(@"d3dmetal.setup.status.requires-4b4", @"Requires 4.0 beta 4+")
                               toolTip:nil];
        [self.slicesRow setBadgeState:VIMD3DMetalBadgeNeutral
                               detail:VIMLocalized(@"d3dmetal.setup.status.arm64-pending", @"Requires ARM64")
                              toolTip:nil];
        [self.minOSRow setBadgeState:VIMD3DMetalBadgeNeutral
                              detail:[NSString stringWithFormat:VIMLocalized(@"d3dmetal.setup.status.host-os", @"Running macOS %@"), v.hostOSString]
                             toolTip:nil];
        [self.selfTestRow setBadgeState:VIMD3DMetalBadgeNeutral
                                 detail:VIMLocalized(@"d3dmetal.setup.status.selftest-unconfigured", @"Not configured")
                                toolTip:nil];
        self.diagnosticLabel.hidden = YES;
        self.diagnosticLabel.stringValue = @"";
        if (!self.busy) {
            self.footerStatusLabel.stringValue = VIMLocalized(@"d3dmetal.setup.footer.default", @"Built-in DXMT is ready with zero setup.");
        }
        [self updateButtons];
        return;
    }

    NSString *originTag = v.isManagedCopy
        ? VIMLocalized(@"d3dmetal.setup.origin.managed", @"Managed")
        : VIMLocalized(@"d3dmetal.setup.origin.external", @"External");
    NSString *pathDisplay = [NSString stringWithFormat:@"%@ (%@)", configuredPath.stringByAbbreviatingWithTildeInPath, originTag];
    [self.pathRow setBadgeState:(v.valid ? VIMD3DMetalBadgePass : VIMD3DMetalBadgeFail)
                         detail:pathDisplay
                        toolTip:configuredPath];

    NSString *verDetail = v.displayVersion;
    BOOL verOK = v.versionSupported && v.sourceVersionSupported;
    [self.versionRow setBadgeState:(verOK ? VIMD3DMetalBadgePass : VIMD3DMetalBadgeFail)
                            detail:verOK
                                ? [NSString stringWithFormat:VIMLocalized(@"d3dmetal.setup.status.version-ok", @"%@ · Compatible"), verDetail]
                                : [NSString stringWithFormat:VIMLocalized(@"d3dmetal.setup.status.version-bad", @"%@ · Requires ≥ 4.0b4"), verDetail]
                           toolTip:v.sourceVersionDisplay.length ? [NSString stringWithFormat:@"Source %@", v.sourceVersionDisplay] : nil];

    if (v.allARM64Present) {
        [self.slicesRow setBadgeState:VIMD3DMetalBadgePass
                               detail:[NSString stringWithFormat:VIMLocalized(@"d3dmetal.setup.status.arm64-ok", @"Native ARM64 (%lu/%lu)"), (unsigned long)v.arm64SliceCount, (unsigned long)v.expectedBinaryCount]
                              toolTip:nil];
    } else if (v.x86_64Only) {
        [self.slicesRow setBadgeState:VIMD3DMetalBadgeFail
                               detail:[NSString stringWithFormat:VIMLocalized(@"d3dmetal.setup.status.arm64-x86only", @"x86_64 only (0/%lu ARM64)"), (unsigned long)v.expectedBinaryCount]
                              toolTip:nil];
    } else {
        [self.slicesRow setBadgeState:VIMD3DMetalBadgeFail
                               detail:[NSString stringWithFormat:VIMLocalized(@"d3dmetal.setup.status.arm64-partial", @"Partial ARM64 (%lu/%lu)"), (unsigned long)v.arm64SliceCount, (unsigned long)v.expectedBinaryCount]
                              toolTip:nil];
    }

    if (v.hasMinOS) {
        NSString *osDetail = v.hostOSCompatible
            ? [NSString stringWithFormat:VIMLocalized(@"d3dmetal.setup.status.minos-ok", @"macOS %@+ · Compatible"), v.requiredMinOSString]
            : [NSString stringWithFormat:VIMLocalized(@"d3dmetal.setup.status.minos-bad", @"Requires macOS %@+ (current %@)"), v.requiredMinOSString, v.hostOSString];
        [self.minOSRow setBadgeState:(v.hostOSCompatible ? VIMD3DMetalBadgePass : VIMD3DMetalBadgeFail)
                              detail:osDetail
                             toolTip:nil];
    } else {
        [self.minOSRow setBadgeState:VIMD3DMetalBadgeWarn
                              detail:[NSString stringWithFormat:VIMLocalized(@"d3dmetal.setup.status.host-os", @"Running macOS %@"), v.hostOSString]
                             toolTip:nil];
    }

    NSString *persistedSelfTestFailure = v.valid ? [VIMD3DMetalManager lastSelfTestFailureForFrameworkAtPath:configuredPath] : nil;
    if (self.lastSelfTest) {
        if (self.lastSelfTest.passed) {
            NSString *gpuDetail = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.setup.status.selftest-pass", @"Passed · %@ (D3D %@)"),
                                   self.lastSelfTest.gpuName ?: @"Apple GPU",
                                   self.lastSelfTest.featureLevel ?: @"11.1"];
            NSString *tip = [NSString stringWithFormat:@"ABI v%u · D3DMetal %@", self.lastSelfTest.abiVersion, self.lastSelfTest.frameworkVersion ?: v.displayVersion];
            [self.selfTestRow setBadgeState:VIMD3DMetalBadgePass detail:gpuDetail toolTip:tip];
        } else {
            [self.selfTestRow setBadgeState:VIMD3DMetalBadgeFail
                                     detail:self.lastSelfTest.errorMessage ?: VIMLocalized(@"d3dmetal.setup.status.selftest-fail", @"Self-test failed.")
                                    toolTip:self.lastSelfTest.errorMessage];
        }
    } else if (persistedSelfTestFailure.length) {
        [self.selfTestRow setBadgeState:VIMD3DMetalBadgeFail
                                 detail:persistedSelfTestFailure
                                toolTip:persistedSelfTestFailure];
    } else if (v.valid) {
        [self.selfTestRow setBadgeState:VIMD3DMetalBadgeWarn
                                 detail:VIMLocalized(@"d3dmetal.setup.status.selftest-ready", @"Not run yet")
                                toolTip:nil];
    } else {
        [self.selfTestRow setBadgeState:VIMD3DMetalBadgeFail
                                 detail:VIMLocalized(@"d3dmetal.setup.status.selftest-blocked", @"Requires compatible framework")
                                toolTip:nil];
    }

    if (!v.valid && v.failureReason.length) {
        self.diagnosticLabel.stringValue = v.failureReason;
        self.diagnosticLabel.hidden = NO;
    } else {
        self.diagnosticLabel.stringValue = @"";
        self.diagnosticLabel.hidden = YES;
    }

    if (!self.busy) {
        BOOL selfTestFailed = (self.lastSelfTest && !self.lastSelfTest.passed) || persistedSelfTestFailure.length > 0;
        if (!v.valid) {
            self.footerStatusLabel.stringValue = VIMLocalized(@"d3dmetal.setup.footer.invalid", @"Unavailable. Windows VMs will use built-in DXMT.");
        } else if (selfTestFailed) {
            self.footerStatusLabel.stringValue = VIMLocalized(@"d3dmetal.setup.footer.selftest-fail", @"Self-test failed. See status checklist for details.");
        } else {
            self.footerStatusLabel.stringValue = VIMLocalized(@"d3dmetal.setup.footer.ready", @"Ready. Select Apple D3DMetal in a VM’s Graphics settings to use it.");
        }
    }
    [self updateButtons];
}

#pragma mark - Tab 1: Apple Developer Official Downloader

- (void)openInAppAppleDownloader:(id)sender {
    (void)sender;
    if (self.busy) return;
    __weak typeof(self) weakSelf = self;
    self.activeAppleDownloader = [VIMD3DMetalAppleDownloader presentFromWindow:self.window
                                                                    completion:^(VIMD3DMetalValidationResult *result, NSError *error) {
        __strong typeof(weakSelf) strongSelf = weakSelf;
        if (!strongSelf) return;
        strongSelf.activeAppleDownloader = nil;
        if (result.valid && !error) {
            strongSelf.lastSelfTest = nil;
            [strongSelf refreshStatus];
            [strongSelf runSelfTest:nil];
        } else if (error) {
            VIMPresentError(error, strongSelf.window);
        }
    }];
}

- (void)openAppleDeveloperDownloads:(id)sender {
    (void)sender;
    NSURL *url = [VIMD3DMetalAppleDownloader evaluationEnvironmentSearchURL];
    if (url) [NSWorkspace.sharedWorkspace openURL:url];
    if (self.watchDownloadsCheckbox.state == NSControlStateValueOff) {
        self.watchDownloadsCheckbox.state = NSControlStateValueOn;
        [self toggleWatchDownloads:self.watchDownloadsCheckbox];
    }
}

- (void)toggleWatchDownloads:(NSButton *)sender {
    if (sender.state == NSControlStateValueOn) {
        if (!self.downloadsWatcher) {
            self.downloadsWatcher = [[VIMD3DMetalDownloadsWatcher alloc] initWithDirectoryURL:[VIMD3DMetalDownloadsWatcher defaultDownloadsDirectoryURL]];
            __weak typeof(self) weakSelf = self;
            self.downloadsWatcher.onCandidateDMGDetected = ^(NSURL *dmgURL) {
                __strong typeof(weakSelf) strongSelf = weakSelf;
                if (!strongSelf) return;
                if (strongSelf.busy) {
                    strongSelf.deferredDetectedDMGURL = dmgURL;
                    return;
                }
                strongSelf.watchDownloadsStatusLabel.stringValue = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.setup.apple.watch-detected", @"Detected %@ — importing…"), dmgURL.lastPathComponent];
                [strongSelf performDMGImportFromURL:dmgURL];
            };
        }
        NSError *err = nil;
        if ([self.downloadsWatcher startWatchingWithError:&err]) {
            self.watchDownloadsStatusLabel.stringValue = VIMLocalized(@"d3dmetal.setup.apple.watch-active", @"Watching ~/Downloads for Evaluation environment / Game Porting Toolkit .dmg…");
        } else {
            sender.state = NSControlStateValueOff;
            self.watchDownloadsStatusLabel.stringValue = err.localizedDescription ?: @"";
        }
    } else {
        [self.downloadsWatcher stopWatching];
        self.watchDownloadsStatusLabel.stringValue = @"";
    }
}

#pragma mark - Tab 2: Partial ZIP & CrossOver Official Feed

- (void)startPartialZipDownload:(id)sender {
    (void)sender;
    if (self.busy) return;
    NSString *raw = [self.partialZipURLField.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    NSURL *url = raw.length ? [NSURL URLWithString:raw] : nil;
    if (!url || (![url.scheme.lowercaseString isEqualToString:@"https"] && ![url.scheme.lowercaseString isEqualToString:@"http"])) {
        NSAlert *alert = [NSAlert new];
        alert.alertStyle = NSAlertStyleWarning;
        alert.messageText = VIMLocalized(@"d3dmetal.setup.pzip.invalid-url-title", @"Invalid Archive URL");
        alert.informativeText = VIMLocalized(@"d3dmetal.pzip.invalid-url", @"Please enter a valid HTTP or HTTPS URL to a .zip archive.");
        [alert addButtonWithTitle:VIMLocalized(@"common.ok", @"OK")];
        VIMPresentAlert(alert, self.window, nil);
        return;
    }
    [self runPartialZipInstallFromURL:url sourceSummary:nil];
}

- (void)checkCrossOverOfficialFeed:(id)sender {
    (void)sender;
    if (self.busy) return;

    [self setBusyState:YES message:VIMLocalized(@"d3dmetal.setup.pzip.fetching-feed", @"Checking CrossOver official feed (cxmac.xml)…")];
    self.partialZipProgressBar.hidden = NO;
    self.partialZipProgressBar.indeterminate = YES;
    [self.partialZipProgressBar startAnimation:nil];
    self.partialZipStatusLabel.textColor = NSColor.secondaryLabelColor;
    self.partialZipStatusLabel.stringValue = VIMLocalized(@"d3dmetal.setup.pzip.fetching-feed", @"Checking CrossOver official feed (cxmac.xml)…");

    self.appcastGeneration += 1;
    uint64_t generation = self.appcastGeneration;
    __weak typeof(self) weakSelf = self;
    self.activeAppcastTask = [VIMD3DMetalPartialZipDownloader fetchCrossOverAppcastCompletion:^(VIMD3DMetalAppcastEntry *latest, NSError *error) {
        __strong typeof(weakSelf) strongSelf = weakSelf;
        if (!strongSelf || strongSelf.appcastGeneration != generation) return;
        strongSelf.activeAppcastTask = nil;
        if (error || !latest) {
            [strongSelf.partialZipProgressBar stopAnimation:nil];
            strongSelf.partialZipProgressBar.hidden = YES;
            [strongSelf setBusyState:NO message:nil];
            strongSelf.partialZipStatusLabel.textColor = NSColor.systemRedColor;
            strongSelf.partialZipStatusLabel.stringValue = error.localizedDescription ?: VIMLocalized(@"d3dmetal.pzip.appcast-parse-failed", @"Could not parse CrossOver appcast XML feed.");
            return;
        }
        strongSelf.partialZipURLField.stringValue = latest.enclosureURL.absoluteString ?: @"";
        NSString *feedLabel = latest.title.length ? latest.title : (latest.shortVersion ?: @"CrossOver");
        // Keep busy=YES across the transition so deferred DMG imports cannot race with Partial ZIP.
        [strongSelf runPartialZipInstallFromURL:latest.enclosureURL sourceSummary:feedLabel];
    }];
    [self updateButtons];
}

- (void)runPartialZipInstallFromURL:(NSURL *)url sourceSummary:(nullable NSString *)sourceSummary {
    VIMD3DMetalPartialZipDownloader *dl = [VIMD3DMetalPartialZipDownloader new];
    self.activePartialZipDownloader = dl;
    self.partialZipProgressBar.hidden = NO;
    self.partialZipProgressBar.indeterminate = NO;
    self.partialZipProgressBar.doubleValue = 0.02;
    self.partialZipStatusLabel.textColor = NSColor.secondaryLabelColor;
    NSString *startMsg = sourceSummary.length
        ? [NSString stringWithFormat:VIMLocalized(@"d3dmetal.setup.pzip.probing-named", @"Probing %@ via Partial ZIP…"), sourceSummary]
        : VIMLocalized(@"d3dmetal.pzip.stage.probe-server", @"Probing remote archive capabilities…");
    self.partialZipStatusLabel.stringValue = startMsg;
    [self setBusyState:YES message:startMsg];

    __weak typeof(self) weakSelf = self;
    [dl downloadAndInstallFromURL:url
             destinationDirectory:nil
                  persistDefaults:YES
                         progress:^(NSString *stage, double fraction, uint64_t bytesTransferred) {
        __strong typeof(weakSelf) strongSelf = weakSelf;
        if (!strongSelf) return;
        strongSelf.partialZipProgressBar.doubleValue = MIN(1.0, MAX(0.0, fraction));
        NSString *bytesStr = [NSByteCountFormatter stringFromByteCount:(long long)bytesTransferred countStyle:NSByteCountFormatterCountStyleFile];
        NSString *line = [NSString stringWithFormat:@"%@ · %@", stage, bytesStr];
        strongSelf.partialZipStatusLabel.stringValue = line;
        strongSelf.footerStatusLabel.stringValue = line;
    } completion:^(VIMD3DMetalPartialZipResult *result, NSError *error) {
        __strong typeof(weakSelf) strongSelf = weakSelf;
        if (!strongSelf) return;
        strongSelf.activePartialZipDownloader = nil;
        [strongSelf.partialZipProgressBar stopAnimation:nil];
        strongSelf.partialZipProgressBar.hidden = YES;

        if (result.validation.valid && !error) {
            [strongSelf setBusyState:NO message:nil drainDeferred:NO];
            NSString *transferred = [NSByteCountFormatter stringFromByteCount:(long long)result.bytesTransferred countStyle:NSByteCountFormatterCountStyleFile];
            NSString *total = [NSByteCountFormatter stringFromByteCount:(long long)result.archiveSize countStyle:NSByteCountFormatterCountStyleFile];
            strongSelf.partialZipStatusLabel.textColor = NSColor.systemGreenColor;
            strongSelf.partialZipStatusLabel.stringValue = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.setup.pzip.installed-summary", @"Installed D3DMetal %@ (transferred %@ of %@)."),
                                                            result.validation.displayVersion, transferred, total];
            strongSelf.lastSelfTest = nil;
            [strongSelf refreshStatus];
            [strongSelf runSelfTest:nil];
            return;
        }
        [strongSelf setBusyState:NO message:nil];

        if (error.domain == VIMD3DMetalPartialZipErrorDomain && error.code == VIMD3DMetalPartialZipErrorCancelled) {
            strongSelf.partialZipStatusLabel.textColor = NSColor.secondaryLabelColor;
            strongSelf.partialZipStatusLabel.stringValue = VIMLocalized(@"d3dmetal.pzip.cancelled", @"Download cancelled.");
            return;
        }

        strongSelf.partialZipStatusLabel.textColor = NSColor.systemOrangeColor;
        NSString *errText = error.localizedDescription ?: VIMLocalized(@"d3dmetal.error.invalid-framework", @"The selected D3DMetal.framework is not compatible.");
        if (sourceSummary.length) {
            strongSelf.partialZipStatusLabel.stringValue = [NSString stringWithFormat:@"%@: %@", sourceSummary, errText];
        } else {
            strongSelf.partialZipStatusLabel.stringValue = errText;
        }
        [strongSelf refreshStatus];
    }];
}

- (void)cancelPartialZipOperation:(id)sender {
    (void)sender;
    if (self.activeAppcastTask) {
        self.appcastGeneration += 1;
        [self.activeAppcastTask cancel];
        self.activeAppcastTask = nil;
        [self.partialZipProgressBar stopAnimation:nil];
        self.partialZipProgressBar.hidden = YES;
        self.partialZipStatusLabel.textColor = NSColor.secondaryLabelColor;
        self.partialZipStatusLabel.stringValue = VIMLocalized(@"d3dmetal.pzip.cancelled", @"Download cancelled.");
        [self setBusyState:NO message:nil];
    }
    if (self.activePartialZipDownloader) {
        [self.activePartialZipDownloader cancel];
    }
    [self updateButtons];
}

#pragma mark - Tab 3: Local Import & Detection

- (void)performDMGImportFromURL:(NSURL *)dmgURL {
    [self setBusyState:YES message:VIMLocalized(@"d3dmetal.setup.busy.importing-dmg", @"Importing D3DMetal.framework…")];
    __weak typeof(self) weakSelf = self;
    [VIMD3DMetalManager importFromDMGAtURL:dmgURL completion:^(VIMD3DMetalValidationResult *result, NSError *error) {
        __strong typeof(weakSelf) strongSelf = weakSelf;
        if (!strongSelf) return;
        if (error || !result.valid) {
            [strongSelf setBusyState:NO message:nil];
            [strongSelf refreshStatus];
            NSAlert *alert = [NSAlert new];
            alert.alertStyle = NSAlertStyleWarning;
            alert.messageText = VIMLocalized(@"d3dmetal.setup.alert.import-failed-title", @"Could Not Import D3DMetal.framework");
            alert.informativeText = error.localizedDescription ?: result.failureReason ?: VIMLocalized(@"d3dmetal.error.dmg-import-failed", @"Failed to import D3DMetal.framework from the disk image.");
            [alert addButtonWithTitle:VIMLocalized(@"common.ok", @"OK")];
            VIMPresentAlert(alert, strongSelf.window, nil);
            return;
        }
        [strongSelf setBusyState:NO message:nil drainDeferred:NO];
        strongSelf.lastSelfTest = nil;
        [strongSelf refreshStatus];
        [strongSelf runSelfTest:nil];
    }];
}

- (void)importFromDMG:(id)sender {
    (void)sender;
    if (self.busy) return;
    NSOpenPanel *panel = [NSOpenPanel openPanel];
    panel.canChooseFiles = YES;
    panel.canChooseDirectories = NO;
    panel.allowsMultipleSelection = NO;
    panel.allowedContentTypes = @[UTTypeDiskImage];
    panel.prompt = VIMLocalized(@"d3dmetal.setup.panel.import", @"Import");
    panel.message = VIMLocalized(@"d3dmetal.setup.panel.import-dmg-message", @"Choose Apple’s D3DMetal 4.0 beta 4 or newer disk image (.dmg) to import.");

    __weak typeof(self) weakSelf = self;
    [panel beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response) {
        if (response != NSModalResponseOK || !panel.URL) return;
        [weakSelf performDMGImportFromURL:panel.URL];
    }];
}

- (void)chooseFramework:(id)sender {
    (void)sender;
    if (self.busy) return;
    NSOpenPanel *panel = [NSOpenPanel openPanel];
    panel.canChooseFiles = YES;
    panel.canChooseDirectories = YES;
    panel.treatsFilePackagesAsDirectories = NO;
    panel.allowsMultipleSelection = NO;
    panel.allowedContentTypes = @[UTTypeFramework];
    panel.prompt = VIMLocalized(@"d3dmetal.setup.panel.choose", @"Choose");
    panel.message = VIMLocalized(@"d3dmetal.setup.panel.choose-framework-message", @"Choose an existing Apple D3DMetal.framework (version 4.0 beta 4 or newer with native ARM64 binaries).");

    __weak typeof(self) weakSelf = self;
    [panel beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response) {
        if (response != NSModalResponseOK || !panel.URL) return;
        [weakSelf validateAndPromptInstallForFrameworkURL:panel.URL sourceLabel:nil];
    }];
}

- (void)validateAndPromptInstallForFrameworkURL:(NSURL *)frameworkURL sourceLabel:(nullable NSString *)sourceLabel {
    VIMD3DMetalValidationResult *check = [VIMD3DMetalManager validateFrameworkAtPath:frameworkURL.path];
    if (!check.valid) {
        NSAlert *alert = [NSAlert new];
        alert.alertStyle = NSAlertStyleWarning;
        alert.messageText = VIMLocalized(@"d3dmetal.setup.alert.incompatible-title", @"Incompatible D3DMetal.framework");
        alert.informativeText = check.failureReason ?: VIMLocalized(@"d3dmetal.error.invalid-framework", @"The selected D3DMetal.framework is not compatible.");
        [alert addButtonWithTitle:VIMLocalized(@"common.ok", @"OK")];
        VIMPresentAlert(alert, self.window, nil);
        return;
    }

    if ([VIMD3DMetalManager isManagedFrameworkPath:check.frameworkPath]) {
        NSError *setErr = nil;
        if (![VIMD3DMetalManager setConfiguredFrameworkPath:check.frameworkPath error:&setErr]) {
            VIMPresentError(setErr, self.window);
            return;
        }
        self.lastSelfTest = nil;
        [self refreshStatus];
        [self runSelfTest:nil];
        return;
    }

    NSAlert *choice = [NSAlert new];
    choice.messageText = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.setup.alert.install-mode-title", @"Use D3DMetal %@ (ARM64)?"), check.displayVersion];
    NSString *fromLine = sourceLabel.length
        ? [NSString stringWithFormat:@"%@ (%@)", sourceLabel, check.frameworkPath.stringByAbbreviatingWithTildeInPath]
        : check.frameworkPath.stringByAbbreviatingWithTildeInPath;
    choice.informativeText = [NSString stringWithFormat:VIMLocalized(@"d3dmetal.setup.alert.install-mode-detail", @"Verified %lu/5 ARM64 binaries (macOS %@+).\n%@\n\nCopy into ChimeraVM so it stays available if the original moves, or use it in place."),
                              (unsigned long)check.arm64SliceCount,
                              check.requiredMinOSString ?: @"27.0",
                              fromLine];
    [choice addButtonWithTitle:VIMLocalized(@"d3dmetal.setup.alert.copy-recommended", @"Copy into App")];
    [choice addButtonWithTitle:VIMLocalized(@"d3dmetal.setup.alert.use-in-place", @"Use in Place")];
    [choice addButtonWithTitle:VIMLocalized(@"common.cancel", @"Cancel")];

    __weak typeof(self) weakSelf = self;
    VIMPresentAlert(choice, self.window, ^(NSModalResponse resp) {
        if (resp != NSAlertFirstButtonReturn && resp != NSAlertSecondButtonReturn) return;
        BOOL shouldCopy = (resp == NSAlertFirstButtonReturn);
        [weakSelf setBusyState:YES message:shouldCopy
            ? VIMLocalized(@"d3dmetal.setup.busy.copying", @"Copying D3DMetal.framework…")
            : VIMLocalized(@"d3dmetal.setup.busy.validating", @"Validating D3DMetal.framework…")];
        [VIMD3DMetalManager installFrameworkAtURL:[NSURL fileURLWithPath:check.frameworkPath isDirectory:YES]
                         copyToApplicationSupport:shouldCopy
                                       completion:^(VIMD3DMetalValidationResult *result, NSError *error) {
            __strong typeof(weakSelf) strongSelf = weakSelf;
            if (!strongSelf) return;
            if (error || !result.valid) {
                [strongSelf setBusyState:NO message:nil];
                [strongSelf refreshStatus];
                VIMPresentError(error, strongSelf.window);
                return;
            }
            [strongSelf setBusyState:NO message:nil drainDeferred:NO];
            strongSelf.lastSelfTest = nil;
            [strongSelf refreshStatus];
            [strongSelf runSelfTest:nil];
        }];
    });
}

- (void)autoDetect:(id)sender {
    (void)sender;
    if (self.busy) return;
    NSArray<VIMD3DMetalDetectedCandidate *> *candidates = [VIMD3DMetalManager detectLocalInstallations];
    NSMutableArray<VIMD3DMetalDetectedCandidate *> *validCandidates = [NSMutableArray new];
    NSMutableArray<VIMD3DMetalDetectedCandidate *> *invalidCandidates = [NSMutableArray new];
    for (VIMD3DMetalDetectedCandidate *c in candidates) {
        if (c.validation.valid) [validCandidates addObject:c];
        else [invalidCandidates addObject:c];
    }

    NSMutableString *incompatibleSummary = [NSMutableString new];
    if (invalidCandidates.count) {
        [incompatibleSummary appendString:VIMLocalized(@"d3dmetal.setup.detect.incompatible-header", @"Incompatible local copies skipped:")];
        for (VIMD3DMetalDetectedCandidate *c in invalidCandidates) {
            [incompatibleSummary appendFormat:@"\n• %@: %@", c.sourceLabel, c.validation.failureReason ?: c.validation.displayVersion];
        }
    }

    if (!validCandidates.count) {
        NSAlert *alert = [NSAlert new];
        alert.alertStyle = NSAlertStyleInformational;
        alert.messageText = VIMLocalized(@"d3dmetal.setup.detect.none-title", @"No Compatible ARM64 D3DMetal 4.0 beta 4+ Found");
        if (incompatibleSummary.length) {
            alert.informativeText = [NSString stringWithFormat:@"%@\n\n%@",
                                     incompatibleSummary,
                                     VIMLocalized(@"d3dmetal.setup.detect.import-hint", @"Download Apple’s D3DMetal 4.0 beta 4+ DMG from the Apple Developer tab or import a local DMG.")];
        } else {
            alert.informativeText = VIMLocalized(@"d3dmetal.setup.detect.none-detail", @"No local D3DMetal.framework was found. Use the Apple Developer tab or Partial ZIP tab to acquire D3DMetal 4.0 beta 4+.");
        }
        [alert addButtonWithTitle:VIMLocalized(@"common.ok", @"OK")];
        [alert addButtonWithTitle:VIMLocalized(@"d3dmetal.setup.apple.in-app-button", @"Sign In & Download (In-App)…")];
        __weak typeof(self) weakSelf = self;
        VIMPresentAlert(alert, self.window, ^(NSModalResponse resp) {
            if (resp == NSAlertSecondButtonReturn) [weakSelf openInAppAppleDownloader:nil];
        });
        return;
    }

    NSAlert *alert = [NSAlert new];
    alert.messageText = validCandidates.count == 1
        ? [NSString stringWithFormat:VIMLocalized(@"d3dmetal.setup.detect.found-one-title", @"Found Compatible D3DMetal %@"), validCandidates.firstObject.validation.displayVersion]
        : [NSString stringWithFormat:VIMLocalized(@"d3dmetal.setup.detect.found-many-title", @"Found %lu Compatible D3DMetal Installations"), (unsigned long)validCandidates.count];

    NSMutableString *detail = [NSMutableString new];
    if (validCandidates.count == 1) {
        VIMD3DMetalDetectedCandidate *only = validCandidates.firstObject;
        [detail appendFormat:@"%@ — %@\n%@",
         only.sourceLabel,
         only.validation.displayVersion,
         only.frameworkPath.stringByAbbreviatingWithTildeInPath];
    } else {
        [detail appendString:VIMLocalized(@"d3dmetal.setup.detect.choose-below", @"Choose a compatible ARM64 D3DMetal 4.0 beta 4+ installation below:")];
    }
    if (incompatibleSummary.length) {
        [detail appendFormat:@"\n\n%@", incompatibleSummary];
    }
    alert.informativeText = detail;

    NSPopUpButton *picker = nil;
    if (validCandidates.count > 1) {
        picker = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(0, 0, 380, 26) pullsDown:NO];
        for (VIMD3DMetalDetectedCandidate *c in validCandidates) {
            [picker addItemWithTitle:[NSString stringWithFormat:@"%@ — D3DMetal %@", c.sourceLabel, c.validation.displayVersion]];
            picker.lastItem.representedObject = c;
        }
        alert.accessoryView = picker;
    }

    [alert addButtonWithTitle:VIMLocalized(@"d3dmetal.setup.detect.use-selected", @"Configure Selected…")];
    [alert addButtonWithTitle:VIMLocalized(@"common.cancel", @"Cancel")];

    __weak typeof(self) weakSelf = self;
    VIMPresentAlert(alert, self.window, ^(NSModalResponse resp) {
        if (resp != NSAlertFirstButtonReturn) return;
        VIMD3DMetalDetectedCandidate *chosen = picker ? picker.selectedItem.representedObject : validCandidates.firstObject;
        if (!chosen) return;
        [weakSelf validateAndPromptInstallForFrameworkURL:[NSURL fileURLWithPath:chosen.frameworkPath isDirectory:YES]
                                              sourceLabel:chosen.sourceLabel];
    });
}

#pragma mark - Self-Test & Remove

- (void)runSelfTest:(id)sender {
    (void)sender;
    if (self.busy) return;
    NSString *path = [VIMD3DMetalManager configuredFrameworkPath];
    if (!path.length) return;
    [self setBusyState:YES message:VIMLocalized(@"d3dmetal.setup.busy.selftest", @"Running D3DMetal self-test…")];
    __weak typeof(self) weakSelf = self;
    [VIMD3DMetalManager runSelfTestForFrameworkAtPath:path completion:^(VIMD3DMetalSelfTestResult *result) {
        __strong typeof(weakSelf) strongSelf = weakSelf;
        if (!strongSelf) return;
        [VIMD3DMetalManager recordSelfTestResult:result forFrameworkAtPath:path];
        strongSelf.lastSelfTest = result;
        [strongSelf setBusyState:NO message:result.passed
            ? [NSString stringWithFormat:VIMLocalized(@"d3dmetal.setup.footer.selftest-pass", @"Self-test passed on %@."), result.gpuName ?: @"Apple GPU"]
            : VIMLocalized(@"d3dmetal.setup.footer.selftest-fail", @"Self-test failed. See status checklist for details.")];
        [strongSelf refreshStatus];
    }];
}

- (void)removeConfiguration:(id)sender {
    (void)sender;
    if (self.busy) return;
    BOOL hasManaged = [NSFileManager.defaultManager fileExistsAtPath:[VIMD3DMetalManager managedFrameworkURL].path];
    NSAlert *confirm = [NSAlert new];
    confirm.alertStyle = NSAlertStyleWarning;
    confirm.messageText = VIMLocalized(@"d3dmetal.setup.remove-confirm-title", @"Remove D3DMetal Configuration?");
    confirm.informativeText = hasManaged
        ? VIMLocalized(@"d3dmetal.setup.remove-confirm-managed", @"Removes the imported copy of D3DMetal.framework from ChimeraVM. External apps such as CrossOver are not affected.")
        : VIMLocalized(@"d3dmetal.setup.remove-confirm-external", @"Removes the D3DMetal.framework reference from ChimeraVM. The original file will not be deleted.");
    [confirm addButtonWithTitle:VIMLocalized(@"d3dmetal.setup.remove", @"Remove")];
    [confirm addButtonWithTitle:VIMLocalized(@"common.cancel", @"Cancel")];

    __weak typeof(self) weakSelf = self;
    VIMPresentAlert(confirm, self.window, ^(NSModalResponse resp) {
        if (resp != NSAlertFirstButtonReturn) return;
        NSError *error = nil;
        if (![VIMD3DMetalManager removeManagedCopyAndResetWithError:&error]) {
            VIMPresentError(error, weakSelf.window);
            return;
        }
        weakSelf.lastSelfTest = nil;
        [weakSelf refreshStatus];
    });
}

- (void)closeWindow:(id)sender {
    (void)sender;
    [self.window close];
}

@end
