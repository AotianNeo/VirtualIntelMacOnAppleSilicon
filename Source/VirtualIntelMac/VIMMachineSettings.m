#import "VIMLocalization.h"
#import "VIMGuestFamilies.h"
#import "VIMMachineSettings.h"
#import "VIMSettingsIcon.h"
#import "VIMMachine.h"
#import "VIMMachineCollections.h"
#import "VIMCPUBackend.h"
#import "VIMGuestProductImage.h"
#import "VIMSession.h"
#import "VIMVMwareToolsController.h"
#import "VIMRefreshPreview.h"
#import "VIMWindowsPreferences.h"
#import "VIMMetalView.h"
#import "VIMImageSlots.h"
#import "VIMNetworkDefaults.h"
#import "VIMSMBService.h"
#import "VIMHostAudio.h"
#import "VIMWindowGeometry.h"
#import "VIMAlerts.h"
#import "VIMConfigurationTabs.h"
#import "VIMDiskMaintenance.h"
#import "VIMHostSupport.h"
#import "VIMD3DMetalManager.h"
#import "VIMD3DMetalSetupWindow.h"
#import "VIMFeatureFlags.h"
#import "VIMLibraryViewController.h"
#import "VIMSnapshotManager.h"
#import "VIMSnapshotWindow.h"
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <math.h>
@import AVFoundation;
@import QuartzCore;

// Canonical top-level toolbar section identifiers (also keys for VIMLocalizedLabel).
static NSString *const kVIMSettingsSectionGeneral  = @"General";
static NSString *const kVIMSettingsSectionHardware = @"Hardware";
static NSString *const kVIMSettingsSectionSharing  = @"Sharing";

// Canonical sidebar category identifiers (also keys for VIMLocalizedLabel and
// +showForMachine:section:category:window:). Dispatching by stable category ID
// instead of raw row indices keeps panes invariant when conditional rows such as
// Battery (laptop-only) or future Security/TPM panes are present or absent.
static NSString *const kVIMSettingsCategoryCPUMemory   = @"CPU & Memory";
static NSString *const kVIMSettingsCategoryGraphics    = @"Graphics";
static NSString *const kVIMSettingsCategoryInput       = @"Mouse & Keyboard";
static NSString *const kVIMSettingsCategoryNetwork     = @"Network";
static NSString *const kVIMSettingsCategorySound       = @"Sound";
static NSString *const kVIMSettingsCategoryHardDisk    = @"Hard Disk";
static NSString *const kVIMSettingsCategoryOptical     = @"CD/DVD";
static NSString *const kVIMSettingsCategoryBattery     = @"Battery";
static NSString *const kVIMSettingsCategorySecurity    = @"Security";
static NSString *const kVIMSettingsCategoryFileSharing = @"File Sharing";
static NSString *const kVIMSettingsCategoryRemoteLogin = @"Remote Login";
static NSString *const kVIMSettingsCategoryClipboard   = @"Clipboard";

@interface VIMConfigurationDocument : NSView
@property BOOL drawsWindowBackground;
@end
@implementation VIMConfigurationDocument
- (BOOL)isFlipped {return YES;}
- (void)drawRect:(NSRect)rect {if(self.drawsWindowBackground){[NSColor.windowBackgroundColor setFill];NSRectFill(rect);}}
@end

@interface VIMStorageDistributionBar : NSView @end
@implementation VIMStorageDistributionBar
- (instancetype)initWithFrame:(NSRect)frame {
    if((self=[super initWithFrame:frame])) {
        self.wantsLayer=YES;self.clipsToBounds=YES;
        self.layer.cornerRadius=4;self.layer.masksToBounds=YES;
    }return self;
}
@end

static NSView *VIMStyledConfigurationTabs(NSTabView *tabs) {
    if(@available(macOS 26.0,*))return tabs;
    return [[VIMConfigurationTabs alloc] initWithTabs:tabs];
}

// Native popup rendering indents short and truncated image titles differently.
// Use ordinary image/label views for the closed title; the native popup keeps
// its bezel, arrow, complete menu, keyboard handling and selection/action.
@interface VIMOpticalImageLabel : NSStackView @end
@implementation VIMOpticalImageLabel
- (NSView *)hitTest:(NSPoint)point {return nil;}
@end
static void VIMSetOpticalImageTitle(NSPopUpButton *popup,NSImage *image,NSString *title) {
    NSPopUpButtonCell *cell=popup.cell;cell.usesItemFromMenu=NO;
    cell.menuItem=[[NSMenuItem alloc] initWithTitle:@"" action:nil keyEquivalent:@""];
    NSImageView *icon=[NSImageView imageViewWithImage:image];icon.imageScaling=NSImageScaleProportionallyDown;
    NSTextField *label=[NSTextField labelWithString:title];
    label.font=[NSFont systemFontOfSize:popup.font.pointSize weight:NSFontWeightRegular];label.textColor=NSColor.controlTextColor;
    label.lineBreakMode=NSLineBreakByTruncatingTail;label.usesSingleLineMode=YES;
    [label setContentCompressionResistancePriority:NSLayoutPriorityDefaultLow forOrientation:NSLayoutConstraintOrientationHorizontal];
    VIMOpticalImageLabel *content=[VIMOpticalImageLabel stackViewWithViews:@[icon,label]];
    content.spacing=6;content.alignment=NSLayoutAttributeCenterY;content.translatesAutoresizingMaskIntoConstraints=NO;
    for(NSView *view in @[icon,label,content])view.accessibilityElement=NO;
    popup.accessibilityLabel=title;popup.toolTip=title;[popup addSubview:content];
    [NSLayoutConstraint activateConstraints:@[[icon.widthAnchor constraintEqualToConstant:16],[icon.heightAnchor constraintEqualToConstant:16],
        [content.leadingAnchor constraintEqualToAnchor:popup.leadingAnchor constant:5],
        [content.trailingAnchor constraintEqualToAnchor:popup.trailingAnchor constant:-25],
        [content.centerYAnchor constraintEqualToAnchor:popup.centerYAnchor]]];
}

// Retained by the configuration controller until the native sheet is dismissed.
// Validation keeps the editor open rather than losing the user's input.
@interface VIMConfigurationSheet : NSWindowController
@property(copy) BOOL (^save)(NSWindow *);
- (instancetype)initWithTitle:(NSString *)title content:(NSView *)content;
@end
@implementation VIMConfigurationSheet
- (instancetype)initWithTitle:(NSString *)title content:(NSView *)content {
    NSWindow *window=[[NSWindow alloc] initWithContentRect:NSMakeRect(0,0,420,180) styleMask:NSWindowStyleMaskTitled backing:NSBackingStoreBuffered defer:NO];
    if((self=[super initWithWindow:window])) {
        window.title=title;window.releasedWhenClosed=NO;
        NSButton *cancel=[NSButton buttonWithTitle:VIMLocalized(@"common.cancel", @"Cancel") target:self action:@selector(cancel:)];cancel.keyEquivalent=@"\e";
        NSButton *save=[NSButton buttonWithTitle:VIMLocalized(@"common.ok", @"OK") target:self action:@selector(save:)];save.keyEquivalent=@"\r";
        NSStackView *buttons=[NSStackView stackViewWithViews:@[cancel,save]];buttons.spacing=12;
        for(NSButton *button in @[cancel,save])[button.widthAnchor constraintGreaterThanOrEqualToConstant:80].active=YES;
        NSView *root=window.contentView;
        for(NSView *view in @[content,buttons]){view.translatesAutoresizingMaskIntoConstraints=NO;[root addSubview:view];}
        [NSLayoutConstraint activateConstraints:@[[content.leadingAnchor constraintEqualToAnchor:root.leadingAnchor constant:24],
            [content.trailingAnchor constraintEqualToAnchor:root.trailingAnchor constant:-24],
            [content.topAnchor constraintEqualToAnchor:root.topAnchor constant:24],
            [buttons.topAnchor constraintEqualToAnchor:content.bottomAnchor constant:24],
            [buttons.trailingAnchor constraintEqualToAnchor:root.trailingAnchor constant:-24],
            [buttons.bottomAnchor constraintEqualToAnchor:root.bottomAnchor constant:-20]]];
        [window setContentSize:NSMakeSize(MAX(420,content.fittingSize.width+48),content.fittingSize.height+84)];
    }return self;
}
- (void)cancel:(id)sender {[self.window.sheetParent endSheet:self.window];}
- (void)save:(id)sender {if(!self.save||self.save(self.window))[self.window.sheetParent endSheet:self.window];}
@end

@interface VIMConfigurationSidebar : NSTableView
@property(copy) NSArray<NSString *> *categories;
@end
@implementation VIMConfigurationSidebar
@end
@interface VIMFixedSidebarClip : NSClipView
@end
@implementation VIMFixedSidebarClip
- (NSRect)constrainBoundsRect:(NSRect)proposed {
    NSRect bounds=[super constrainBoundsRect:proposed];bounds.origin=NSZeroPoint;return bounds;
}
@end
@interface VIMFixedSidebarScroll : NSScrollView
@end
@implementation VIMFixedSidebarScroll
- (void)scrollWheel:(NSEvent *)event {} // All categories fit; this is not scrollable content.
@end

@interface VIMSharedFoldersEmptyView : NSView
@end
@implementation VIMSharedFoldersEmptyView
- (NSView *)hitTest:(NSPoint)point {(void)point;return nil;}
@end

@interface VIMSharedFoldersTableView : NSTableView
@property(copy, nullable) void (^deleteKeyHandler)(void);
@property(copy, nullable) void (^dragHighlightHandler)(BOOL active);
@end
@implementation VIMSharedFoldersTableView
- (void)keyDown:(NSEvent *)event {
    NSString *chars=event.charactersIgnoringModifiers;
    if(chars.length==1) {
        unichar ch=[chars characterAtIndex:0];
        NSEventModifierFlags mods=event.modifierFlags&NSEventModifierFlagDeviceIndependentFlagsMask;
        BOOL allowedMods=(mods==0||mods==NSEventModifierFlagCommand||mods==NSEventModifierFlagFunction);
        if(allowedMods&&(ch==NSDeleteCharacter||ch==NSBackspaceCharacter||ch==NSDeleteFunctionKey)) {
            if(self.selectedRowIndexes.count>0&&self.deleteKeyHandler) {
                self.deleteKeyHandler();
                return;
            }
        }
    }
    [super keyDown:event];
}
- (NSDragOperation)draggingEntered:(id<NSDraggingInfo>)sender {
    NSDragOperation op=[super draggingEntered:sender];
    if(self.dragHighlightHandler)self.dragHighlightHandler(op!=NSDragOperationNone);
    return op;
}
- (void)draggingExited:(id<NSDraggingInfo>)sender {
    [super draggingExited:sender];
    if(self.dragHighlightHandler)self.dragHighlightHandler(NO);
}
- (void)draggingEnded:(id<NSDraggingInfo>)sender {
    [super draggingEnded:sender];
    if(self.dragHighlightHandler)self.dragHighlightHandler(NO);
}
- (void)concludeDragOperation:(id<NSDraggingInfo>)sender {
    [super concludeDragOperation:sender];
    if(self.dragHighlightHandler)self.dragHighlightHandler(NO);
}
@end

@interface VIMSharedFoldersListCardView : NSView
@property(nonatomic) BOOL dragHighlighted;
@end
@implementation VIMSharedFoldersListCardView
- (instancetype)initWithFrame:(NSRect)frame {
    if((self=[super initWithFrame:frame])) {
        self.wantsLayer=YES;
        self.clipsToBounds=YES;
        self.layer.cornerRadius=8.0;
        self.layer.cornerCurve=kCACornerCurveContinuous;
        self.layer.masksToBounds=YES;
        [self updateCardAppearance];
    }
    return self;
}
- (void)setDragHighlighted:(BOOL)dragHighlighted {
    if(_dragHighlighted==dragHighlighted)return;
    _dragHighlighted=dragHighlighted;
    [self updateCardAppearance];
}
- (void)viewDidChangeEffectiveAppearance {
    [super viewDidChangeEffectiveAppearance];
    [self updateCardAppearance];
}
- (void)updateCardAppearance {
    [self.effectiveAppearance performAsCurrentDrawingAppearance:^{
        self.layer.backgroundColor=NSColor.textBackgroundColor.CGColor;
        self.layer.borderColor=self.dragHighlighted
            ?NSColor.controlAccentColor.CGColor
            :NSColor.separatorColor.CGColor;
        self.layer.borderWidth=self.dragHighlighted?1.5:0.5;
    }];
}
@end

@interface VIMSharedFolderRowCell : NSTableCellView
@property NSImageView *folderIconView;
@property NSTextField *nameLabel;
@property NSTextField *missingBadge;
@property NSTextField *pathLabel;
@property NSPopUpButton *accessPopup;
@property NSDictionary *entry;
@property BOOL missing;
@end
@implementation VIMSharedFolderRowCell
- (void)setBackgroundStyle:(NSBackgroundStyle)backgroundStyle {
    [super setBackgroundStyle:backgroundStyle];
    BOOL emphasized=(backgroundStyle==NSBackgroundStyleEmphasized);
    self.nameLabel.textColor=emphasized?NSColor.selectedControlTextColor:(self.missing?NSColor.secondaryLabelColor:NSColor.labelColor);
    self.pathLabel.textColor=emphasized?[NSColor.selectedControlTextColor colorWithAlphaComponent:0.82]:NSColor.secondaryLabelColor;
    if(self.missingBadge) {
        self.missingBadge.textColor=emphasized?NSColor.selectedControlTextColor:NSColor.systemOrangeColor;
    }
    if(self.missing) {
        self.folderIconView.contentTintColor=emphasized?NSColor.selectedControlTextColor:NSColor.systemOrangeColor;
    }
}
@end

static NSString *VIMNormalizedSharedFolderPath(NSString *path) {
    if(!path.length)return @"";
    NSURL *url=[NSURL fileURLWithPath:path];
    return url.standardizedURL.path?:path;
}

static BOOL VIMSharedFolderPathExistsAsDirectory(NSString *path) {
    if(!path.length)return NO;
    BOOL isDir=NO;
    NSFileManager *fm=NSFileManager.defaultManager;
    return [fm fileExistsAtPath:path isDirectory:&isDir]&&isDir&&[fm isReadableFileAtPath:path];
}

static NSArray<NSURL *> *VIMExtractSharedFolderURLsFromPasteboard(NSPasteboard *pasteboard) {
    NSArray<NSURL *> *urls=[pasteboard readObjectsForClasses:@[NSURL.class]
                                                     options:@{NSPasteboardURLReadingFileURLsOnlyKey:@YES}];
    NSMutableArray<NSURL *> *directories=[NSMutableArray new];
    for(NSURL *url in urls) {
        if(!url.isFileURL||!url.path.length)continue;
        NSNumber *isPackage=nil;
        [url getResourceValue:&isPackage forKey:NSURLIsPackageKey error:nil];
        if(isPackage.boolValue)continue;
        if(VIMSharedFolderPathExistsAsDirectory(url.path)) {
            [directories addObject:url.standardizedURL?:url];
        }
    }
    return directories;
}

@interface VIMConfigurationWindow : NSWindowController <NSToolbarDelegate,NSTableViewDelegate,NSTableViewDataSource,NSTextFieldDelegate,NSTextViewDelegate,NSWindowDelegate,NSTabViewDelegate,NSMenuDelegate>
@property VIMMachine *machine;
@property NSDictionary *renderValues;
@property(copy) void (^completion)(void);
@property NSString *section;
@property(nonatomic, copy) NSString *selectedCategory;
@property NSView *body;
@property NSTextField *feedback;
@property NSMutableDictionary<NSString *,NSControl *> *fields;
@property BOOL invalidField;
@property BOOL hostFiles;
@property VIMConfigurationSheet *editorSheet;
@property NSString *guestUsername;
@property NSSlider *memorySlider;
@property NSTextField *memoryValue;
@property NSStepper *memoryStepper;
@property VIMRefreshPreview *refreshPreview;
@property NSSlider *metalFXSharpnessSlider;
@property NSTextField *metalFXSharpnessValue;
@property NSSlider *fsrSharpnessSlider;
@property NSTextField *fsrSharpnessValue;
@property NSTextView *descriptionEditor;
@property uint64_t diskBytes;
@property uint64_t otherBytes;
@property BOOL sizesReady;
@property NSTimer *descriptionTimer;
@property VIMConfigurationSidebar *sidebar;
@property VIMSharedFoldersTableView *sharedFoldersTable;
@property NSArray<NSDictionary *> *sharedFoldersItems;
@property VIMSharedFoldersListCardView *sharedFoldersListBox;
@property NSView *sharedFoldersEmptyView;
@property NSSegmentedControl *sharedFoldersActions;
@property NSTextField *sharedFoldersFooterLabel;
@property NSMenu *sharedFoldersContextMenu;
@property NSTimer *sharedFoldersStatusTimer;
@property NSString *sharedFoldersTransientStatus;
@property NSWindow *maintenanceWindow;
@property VIMInstallationActivity *diskActivity;
@end

static const CGFloat kVIMSettingsWindowWidth = 720;

static double VIMMemorySliderPositionForMiB(NSUInteger mib, NSUInteger maxMiB) {
    double clamped=MAX(1024.0,MIN((double)MAX((NSUInteger)1024,maxMiB),(double)mib));
    return log2(clamped/1024.0);
}
static NSUInteger VIMMemoryMiBForLogSlider(double pos, NSUInteger maxMiB, double *snappedPos) {
    NSUInteger hi=MAX((NSUInteger)1024,maxMiB);
    double maxX=log2((double)hi/1024.0);
    double x=MAX(0.0,MIN(maxX,pos));
    double nearestN=round(x);
    double snapRadius=maxX>0.0?MIN(0.14,maxX*0.032):0.0;
    if(nearestN>=0.0&&nearestN<20.0) {
        NSUInteger pow2MiB=(1ULL<<(NSUInteger)nearestN)*1024ULL;
        if(pow2MiB>=1024&&pow2MiB<=hi&&fabs(x-nearestN)<=snapRadius) {
            if(snappedPos)*snappedPos=nearestN;
            return pow2MiB;
        }
    }
    if(maxX>0.0&&(maxX-x)<=maxX*0.02) {
        if(snappedPos)*snappedPos=maxX;
        return hi;
    }
    double rawMiB=exp2(x)*1024.0;
    double step=rawMiB<2048.0?128.0:(rawMiB<4096.0?256.0:(rawMiB<8192.0?512.0:1024.0));
    NSUInteger mib=(NSUInteger)llround(rawMiB/step)*(NSUInteger)step;
    mib=MAX((NSUInteger)1024,MIN(hi,mib));
    if(snappedPos)*snappedPos=x;
    return mib;
}
static NSView *VIMMemoryLogTickAxis(NSUInteger maxMiB, CGFloat width) {
    NSView *axis=[NSView new];
    axis.translatesAutoresizingMaskIntoConstraints=NO;
    [axis.widthAnchor constraintEqualToConstant:width].active=YES;
    [axis.heightAnchor constraintEqualToConstant:15].active=YES;
    double maxGiB=MAX(1.0,(double)maxMiB/1024.0);
    double maxX=log2(maxGiB);
    NSTextField *(^makeTick)(NSString *)=^NSTextField *(NSString *text){
        NSTextField *label=[NSTextField labelWithString:text];
        label.font=[NSFont monospacedDigitSystemFontOfSize:10.5 weight:NSFontWeightRegular];
        label.textColor=NSColor.secondaryLabelColor;
        label.translatesAutoresizingMaskIntoConstraints=NO;
        [axis addSubview:label];
        [label.topAnchor constraintEqualToAnchor:axis.topAnchor].active=YES;
        return label;
    };
    NSTextField *low=makeTick(@"1 GB");
    [low.leadingAnchor constraintEqualToAnchor:axis.leadingAnchor].active=YES;
    if(maxX>0.01) {
        NSTextField *high=makeTick([NSString stringWithFormat:@"%.0f GB",floor(maxGiB)]);
        [high.trailingAnchor constraintEqualToAnchor:axis.trailingAnchor].active=YES;
        CGFloat lowRight=ceil(low.intrinsicContentSize.width);
        CGFloat highLeft=width-ceil(high.intrinsicContentSize.width);
        CGFloat trackInset=8.0,trackSpan=MAX(1.0,width-trackInset*2.0);
        for(NSUInteger g=2;(double)g<maxGiB-0.01;g*=2) {
            double frac=log2((double)g)/maxX;
            NSString *text=[NSString stringWithFormat:@"%lu",(unsigned long)g];
            NSTextField *tick=makeTick(text);
            CGFloat halfW=ceil(tick.intrinsicContentSize.width/2.0);
            CGFloat centerX=trackInset+frac*trackSpan;
            if(centerX-halfW<lowRight+8.0||centerX+halfW>highLeft-8.0) {
                [tick removeFromSuperview];
                continue;
            }
            [tick.centerXAnchor constraintEqualToAnchor:axis.leadingAnchor constant:centerX].active=YES;
        }
    }
    return axis;
}

static NSTextField *VIMText(NSString *text,BOOL heading) {
    NSTextField *label=[NSTextField wrappingLabelWithString:text?:@""];label.selectable=NO;
    label.font=[NSFont systemFontOfSize:13 weight:heading?NSFontWeightSemibold:NSFontWeightRegular];
    label.textColor=heading?NSColor.labelColor:NSColor.secondaryLabelColor;return label;
}
static NSStackView *VIMColumn(NSArray<NSView *> *views) {
    NSStackView *stack=[NSStackView stackViewWithViews:views];stack.orientation=NSUserInterfaceLayoutOrientationVertical;
    stack.alignment=NSLayoutAttributeLeading;stack.spacing=16;return stack;
}
static NSImageView *VIMDiskSymbol(CGFloat size) {
    NSImageView *icon=[NSImageView imageViewWithImage:[NSImage imageWithSystemSymbolName:@"internaldrive" accessibilityDescription:nil]];
    icon.symbolConfiguration=[NSImageSymbolConfiguration configurationWithPointSize:size weight:NSFontWeightRegular];
    icon.contentTintColor=NSColor.secondaryLabelColor;
    [icon.widthAnchor constraintEqualToConstant:size+8].active=YES;
    [icon.heightAnchor constraintEqualToConstant:size+8].active=YES;return icon;
}
static NSScrollView *VIMSharingScrollPane(NSView *pane) {
    NSScrollView *scroll=[NSScrollView new];scroll.hasVerticalScroller=YES;scroll.autohidesScrollers=YES;
    scroll.drawsBackground=NO;scroll.borderType=NSNoBorder;
    scroll.verticalScrollElasticity=NSScrollElasticityNone;scroll.horizontalScrollElasticity=NSScrollElasticityNone;
    VIMConfigurationDocument *document=[VIMConfigurationDocument new];document.translatesAutoresizingMaskIntoConstraints=NO;
    scroll.documentView=document;pane.translatesAutoresizingMaskIntoConstraints=NO;[document addSubview:pane];
    // Keep padding in the document so the last line and its bottom margin can
    // scroll fully into view. The scroll view itself fills the native tab pane.
    NSLayoutConstraint *fit=[document.heightAnchor constraintEqualToAnchor:pane.heightAnchor constant:40];fit.priority=750;
    [NSLayoutConstraint activateConstraints:@[[document.leadingAnchor constraintEqualToAnchor:scroll.contentView.leadingAnchor],
        [document.topAnchor constraintEqualToAnchor:scroll.contentView.topAnchor],
        [document.widthAnchor constraintEqualToAnchor:scroll.contentView.widthAnchor],
        [document.heightAnchor constraintGreaterThanOrEqualToAnchor:scroll.contentView.heightAnchor],fit,
        [pane.leadingAnchor constraintEqualToAnchor:document.leadingAnchor constant:20],
        [pane.trailingAnchor constraintEqualToAnchor:document.trailingAnchor constant:-20],
        [pane.topAnchor constraintEqualToAnchor:document.topAnchor constant:20],
        [pane.bottomAnchor constraintLessThanOrEqualToAnchor:document.bottomAnchor constant:-20]]];
    for(NSView *view in pane.subviews)if([view isKindOfClass:NSTextField.class]&&![(NSTextField *)view isEditable])
        [view.widthAnchor constraintEqualToAnchor:pane.widthAnchor].active=YES;
    return scroll;
}
static void VIMAlignFormBaselines(NSView *view) {
    // Pop-up bezels extend beyond their alignment rects. Older AppKit
    // container defaults can clip that outset; keep clipping only on the
    // actual scrolling viewport, not on the grid/stack/control hierarchy.
    if(![view isKindOfClass:NSScrollView.class]&&![view isKindOfClass:NSClipView.class]&&
       ![view isKindOfClass:VIMStorageDistributionBar.class])view.clipsToBounds=NO;
    if([view isKindOfClass:NSGridView.class]) {
        NSGridView *grid=(NSGridView *)view;grid.rowAlignment=NSGridRowAlignmentFirstBaseline;
        if(grid.numberOfColumns==2) {
            CGFloat captionWidth=0;
            for(NSInteger row=0;row<grid.numberOfRows;row++) {
                NSView *caption=[grid cellAtColumnIndex:0 rowIndex:row].contentView;
                if([caption isKindOfClass:NSTextField.class]) {
                    ((NSTextField *)caption).alignment=NSTextAlignmentRight;
                    captionWidth=MAX(captionWidth,caption.intrinsicContentSize.width);
                }
            }
            if(captionWidth>0)[grid columnAtIndex:0].width=ceil(captionWidth);
            [grid columnAtIndex:0].xPlacement=NSGridCellPlacementTrailing;
            [grid columnAtIndex:1].xPlacement=NSGridCellPlacementLeading;
        }
        for(NSInteger row=0;row<grid.numberOfRows;row++) {
            NSView *value=[grid cellAtColumnIndex:1 rowIndex:row].contentView;
            if([value isKindOfClass:NSStackView.class]||[value isKindOfClass:NSScrollView.class])
                [grid rowAtIndex:row].yPlacement=NSGridCellPlacementTop;
        }
    }
    for(NSView *child in view.subviews)VIMAlignFormBaselines(child);
    // Keep caption columns aligned across sibling two-column grids in the same pane.
    if([view isKindOfClass:NSStackView.class]) {
        CGFloat sharedCaptionWidth=0;
        NSUInteger twoColumnGridCount=0;
        for(NSView *child in ((NSStackView *)view).arrangedSubviews) {
            if([child isKindOfClass:NSGridView.class]&&((NSGridView *)child).numberOfColumns==2) {
                twoColumnGridCount++;
                sharedCaptionWidth=MAX(sharedCaptionWidth,[((NSGridView *)child) columnAtIndex:0].width);
            }
        }
        if(twoColumnGridCount>1&&sharedCaptionWidth>0) {
            for(NSView *child in ((NSStackView *)view).arrangedSubviews) {
                if([child isKindOfClass:NSGridView.class]&&((NSGridView *)child).numberOfColumns==2) {
                    [((NSGridView *)child) columnAtIndex:0].width=sharedCaptionWidth;
                }
            }
        }
    }
}
static BOOL VIMConfigurationFormLayoutIsValid(NSView *view) {
    if([view isKindOfClass:NSGridView.class]) {
        NSGridView *grid=(NSGridView *)view;
        if(grid.numberOfColumns==2)for(NSInteger row=0;row<grid.numberOfRows;row++) {
            NSView *label=[grid cellAtColumnIndex:0 rowIndex:row].contentView;
            if([label isKindOfClass:NSTextField.class]&&
               (((NSTextField *)label).alignment!=NSTextAlignmentRight||[grid columnAtIndex:0].xPlacement!=NSGridCellPlacementTrailing))return NO;
        }
    }
    if([view isKindOfClass:NSPopUpButton.class]&&[view.identifier isEqual:@"CPUBackend"]) {
        NSPopUpButton *backend=(NSPopUpButton *)view;
        if(!backend.enabled)return NO;
#if !defined(__arm64__)
        if(backend.numberOfItems!=1||![backend.titleOfSelectedItem isEqual:@"Hypervisor"])return NO;
#endif
    }
    for(NSView *child in view.subviews)if(!VIMConfigurationFormLayoutIsValid(child))return NO;
    return YES;
}

@implementation VIMConfigurationWindow
- (instancetype)initWithMachine:(VIMMachine *)machine {
    NSWindow *window=[[NSWindow alloc] initWithContentRect:NSMakeRect(0,0,640,300)
        styleMask:NSWindowStyleMaskTitled|NSWindowStyleMaskClosable
        backing:NSBackingStoreBuffered defer:NO];
    if((self=[super initWithWindow:window])) {
        self.machine=machine;self.section=kVIMSettingsSectionHardware;self.selectedCategory=kVIMSettingsCategoryCPUMemory;self.hostFiles=YES;window.releasedWhenClosed=NO;window.delegate=self;window.windowController=self;
        window.backgroundColor=NSColor.windowBackgroundColor;
        window.autorecalculatesKeyViewLoop=YES;
        window.collectionBehavior=NSWindowCollectionBehaviorFullScreenNone;
        self.guestUsername=[NSUserDefaults.standardUserDefaults stringForKey:[@"VIMGuestUsername-" stringByAppendingString:machine.URL.path]]?:@"";
        [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(sessionStateChanged:) name:@"VIMLibraryChanged" object:nil];
        [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(sessionStateChanged:) name:@"VIMNetworkChanged" object:nil];
        [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(machineSettingsChanged:) name:VIMMachineSettingsChanged object:nil];
        [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(machineSettingsChanged:) name:VIMSharingStateInvalidated object:nil];
        [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(sessionStateChanged:) name:VIMD3DMetalConfigurationChangedNotification object:nil];
        [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(sessionStateChanged:) name:@"VIMSnapshotsChanged" object:nil];
        [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(packageRelocated:) name:@"VIMMachineRelocated" object:nil];
        window.title=[NSString stringWithFormat:VIMLocalized(@"ui.configuration", @"“%@” Configuration"),machine.name];
        NSToolbar *toolbar=[[NSToolbar alloc] initWithIdentifier:@"VIMConfigurationToolbar"];
        toolbar.delegate=self;toolbar.displayMode=NSToolbarDisplayModeIconAndLabel;
        toolbar.allowsUserCustomization=NO;toolbar.autosavesConfiguration=NO;
        window.toolbar=toolbar;window.toolbarStyle=NSWindowToolbarStylePreference;
        window.tabbingMode=NSWindowTabbingModeDisallowed;
        toolbar.selectedItemIdentifier=self.section;[self render];[window center];[self readStorageSizes];
    }return self;
}
- (void)detachSharedFoldersUI {
    [self.sharedFoldersStatusTimer invalidate];
    self.sharedFoldersStatusTimer=nil;
    self.sharedFoldersTransientStatus=nil;
    self.sharedFoldersTable.delegate=nil;
    self.sharedFoldersTable.dataSource=nil;
    self.sharedFoldersTable.menu=nil;
    self.sharedFoldersTable.deleteKeyHandler=nil;
    self.sharedFoldersTable.dragHighlightHandler=nil;
    self.sharedFoldersTable=nil;
    self.sharedFoldersContextMenu.delegate=nil;
    self.sharedFoldersContextMenu=nil;
    self.sharedFoldersListBox=nil;
    self.sharedFoldersEmptyView=nil;
    self.sharedFoldersActions=nil;
    self.sharedFoldersFooterLabel=nil;
    self.sharedFoldersItems=nil;
}
- (void)dealloc {
    [self detachSharedFoldersUI];
    [self.descriptionTimer invalidate];
    [NSNotificationCenter.defaultCenter removeObserver:self];
}
- (NSString *)resolvedCategory {
    NSArray<NSString *> *cats=self.categories;
    if(self.selectedCategory.length&&[cats containsObject:self.selectedCategory])return self.selectedCategory;
    return cats.firstObject?:@"";
}
- (BOOL)showsNetworkDetails {
    if(![self.section isEqual:kVIMSettingsSectionSharing])return NO;
    NSString *category=[self resolvedCategory];
    return [category isEqual:kVIMSettingsCategoryRemoteLogin]||
           (!self.machine.windowsGuest&&[category isEqual:kVIMSettingsCategoryFileSharing]);
}
- (void)machineSettingsChanged:(NSNotification *)note {
    if(![note.userInfo[@"Identifier"] isEqual:self.machine.configuration[@"Identifier"]])return;
    NSSet *keys=note.userInfo[@"Keys"];
    NSDictionary *changes=note.userInfo[@"Changes"];
    // Programmatic state changes leave focus intact and do not send actions.
    for(NSString *key in keys) {
        NSButton *button=(id)self.fields[key];
        if([button isKindOfClass:NSButton.class]&&button.action==@selector(saveToggle:))
            button.state=[changes[key] boolValue]?NSControlStateValueOn:NSControlStateValueOff;
    }
    if([keys containsObject:@"DisplayMetalFXSharpness"]&&self.metalFXSharpnessSlider&&[changes[@"DisplayMetalFXSharpness"] isKindOfClass:NSNumber.class]) {
        NSInteger pct=MAX(0,MIN(100,[changes[@"DisplayMetalFXSharpness"] integerValue]));
        self.metalFXSharpnessSlider.doubleValue=(double)pct;
        self.metalFXSharpnessValue.stringValue=[NSString stringWithFormat:VIMLocalized(@"settings.metalfx-sharpness.percent", @"%ld%%"),(long)pct];
    }
    if([keys containsObject:@"DisplayFSRSharpness"]&&self.fsrSharpnessSlider&&[changes[@"DisplayFSRSharpness"] isKindOfClass:NSNumber.class]) {
        NSInteger pct=MAX(0,MIN(100,[changes[@"DisplayFSRSharpness"] integerValue]));
        self.fsrSharpnessSlider.doubleValue=(double)pct;
        self.fsrSharpnessValue.stringValue=[NSString stringWithFormat:VIMLocalized(@"settings.metalfx-sharpness.percent", @"%ld%%"),(long)pct];
    }
    if([self.window.firstResponder isKindOfClass:NSTextView.class])return;
    if([keys containsObject:@"DiskGiB"]) {
        VIMMachine *fresh=[VIMMachine loadURL:self.machine.URL error:nil];
        if([fresh.configuration[@"Identifier"] isEqual:self.machine.configuration[@"Identifier"]])self.machine=fresh;
    }
    if([self.section isEqual:kVIMSettingsSectionGeneral]&&[keys containsObject:@"DiskGiB"]){[self readStorageSizes];[self render];return;}
    if([self.section isEqual:kVIMSettingsSectionSharing]&&[[self resolvedCategory] isEqual:kVIMSettingsCategoryFileSharing]&&self.machine.windowsGuest) {
        if([keys containsObject:@"SharedFolderBackend"]||[keys containsObject:@"NetworkMode"]||[keys containsObject:@"NetworkConnected"]) {
            [self render];return;
        }
        if([keys containsObject:@"SharedFolders"]) {
            if(self.sharedFoldersTable)[self reloadSharedFoldersTableSelectingPaths:nil];
            else [self render];
            return;
        }
    }
    if([self showsNetworkDetails]&&![VIMSession isRunningMachine:self.machine]&&([keys containsObject:@"NetworkMode"]||
       [keys containsObject:@"NetworkConnected"])){[self render];return;}
    if(![self.section isEqual:kVIMSettingsSectionHardware])return;
    // Only rebuild panes whose layout or available choices depend on the edit.
    NSDictionary<NSString *, NSArray<NSString *> *> *paneKeys=@{
        kVIMSettingsCategoryCPUMemory:@[@"CPUBackend",@"X87Mode"],
        kVIMSettingsCategoryGraphics:@[@"DisplayMode",@"RetinaEnabled",@"AutoDisplayScalingEnabled",@"DisplayScalingFilter",@"DisplayRefreshRate",@"DynamicResolutionEnabled",@"NeptuneBackend",@"WindowsVRAMMiB",@"WindowsGPU",@"VirtIOGPUBackend",@"DisplayAdaptiveRefresh"],
        kVIMSettingsCategoryInput:@[@"MouseRegionAccommodation",@"InputReleaseShortcut",@"WindowsKeyboardMapping"],
        kVIMSettingsCategoryNetwork:@[@"NetworkMode",@"NetworkConnected"],
        kVIMSettingsCategorySound:@[@"AudioInputDevice",@"AudioOutputDevice"],
        kVIMSettingsCategoryHardDisk:@[@"DiskGiB",@"WindowsFirmware",@"DiskBus"],
        kVIMSettingsCategoryOptical:@[@"OpticalMedia",@"AdditionalMedia"],
        kVIMSettingsCategorySecurity:@[@"TPMEnabled",@"WindowsFirmware"],
    };
    for(NSString *key in paneKeys[[self resolvedCategory]])
        if([keys containsObject:key]){[self render];return;}
}
- (void)sessionStateChanged:(NSNotification *)notification {
    if([notification.name isEqual:@"VIMNetworkChanged"]) {
        VIMMachine *sender=notification.object;
        if(![self showsNetworkDetails]||![sender.configuration[@"Identifier"] isEqual:self.machine.configuration[@"Identifier"]])return;
    } else if([notification.name isEqual:@"VIMSnapshotsChanged"]) {
        NSURL *package=notification.object;
        if(![package isKindOfClass:NSURL.class]||![package.URLByResolvingSymlinksInPath.path isEqual:self.machine.URL.URLByResolvingSymlinksInPath.path])return;
    } else {
        VIMMachine *fresh=[VIMMachine loadURL:self.machine.URL error:nil];
        if([fresh.configuration[@"Identifier"] isEqual:self.machine.configuration[@"Identifier"]])self.machine=fresh;
    }
    if(!self.window.firstResponder||![self.window.firstResponder isKindOfClass:NSTextView.class]){
        self.guestUsername=[NSUserDefaults.standardUserDefaults stringForKey:[@"VIMGuestUsername-" stringByAppendingString:self.machine.URL.path]]?:@"";
        [self render];
    }
}
- (void)packageRelocated:(NSNotification *)note {
    if(![note.userInfo[@"Identifier"] isEqual:self.machine.configuration[@"Identifier"]])return;
    VIMMachine *fresh=[VIMMachine loadURL:note.userInfo[@"URL"] error:nil];
    if([fresh.configuration[@"Identifier"] isEqual:self.machine.configuration[@"Identifier"]])self.machine=fresh;
    self.window.title=[NSString stringWithFormat:VIMLocalized(@"ui.configuration", @"“%@” Configuration"),self.machine.name];[self render];
}
- (void)readStorageSizes {
    NSURL *package=self.machine.URL;NSString *disk=self.machine.configuration[@"Disk"];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{
        uint64_t diskSize=0,other=0;
        struct stat diskInfo={0};if(disk.length)stat([package URLByAppendingPathComponent:disk].fileSystemRepresentation,&diskInfo);
        NSDirectoryEnumerator *files=[NSFileManager.defaultManager enumeratorAtURL:package includingPropertiesForKeys:@[NSURLIsRegularFileKey,NSURLIsSymbolicLinkKey,NSURLFileAllocatedSizeKey,NSURLFileSizeKey] options:NSDirectoryEnumerationSkipsHiddenFiles errorHandler:nil];
        for(NSURL *file in files) {
            NSDictionary *v=[file resourceValuesForKeys:@[NSURLIsRegularFileKey,NSURLIsSymbolicLinkKey,NSURLFileAllocatedSizeKey,NSURLFileSizeKey] error:nil];
            if([v[NSURLIsSymbolicLinkKey] boolValue]){[files skipDescendants];continue;}
            if(![v[NSURLIsRegularFileKey] boolValue])continue;
            uint64_t size=[v[NSURLFileAllocatedSizeKey] unsignedLongLongValue]?:[v[NSURLFileSizeKey] unsignedLongLongValue];
            struct stat info={0};BOOL isDisk=disk.length&&!stat(file.fileSystemRepresentation,&info)&&info.st_dev==diskInfo.st_dev&&info.st_ino==diskInfo.st_ino;
            if(isDisk)diskSize+=size;else other+=size;
        }
        dispatch_async(dispatch_get_main_queue(),^{
            self.diskBytes=diskSize;self.otherBytes=other;self.sizesReady=YES;
            // Only General displays these values. Replacing Hardware as this
            // scan finishes needlessly recreates its controls just after opening.
            if(self.window.visible&&[self.section isEqual:kVIMSettingsSectionGeneral]&&![self.window.firstResponder isKindOfClass:NSTextView.class])[self render];
        });
    });
}
- (NSArray *)toolbarDefaultItemIdentifiers:(NSToolbar *)toolbar {
    return @[kVIMSettingsSectionGeneral,kVIMSettingsSectionHardware,kVIMSettingsSectionSharing,NSToolbarFlexibleSpaceItemIdentifier];
}
- (NSArray *)toolbarAllowedItemIdentifiers:(NSToolbar *)toolbar {return [self toolbarDefaultItemIdentifiers:toolbar];}
- (NSArray *)toolbarSelectableItemIdentifiers:(NSToolbar *)toolbar {
    return @[kVIMSettingsSectionGeneral,kVIMSettingsSectionHardware,kVIMSettingsSectionSharing];
}
- (NSToolbarItem *)toolbar:(NSToolbar *)toolbar itemForItemIdentifier:(NSString *)identifier willBeInsertedIntoToolbar:(BOOL)insert {
    NSToolbarItem *item=[[NSToolbarItem alloc] initWithItemIdentifier:identifier];item.label=VIMLocalizedLabel(identifier);
    NSString *symbol=@{kVIMSettingsSectionGeneral:@"gearshape",kVIMSettingsSectionHardware:@"cpu",kVIMSettingsSectionSharing:@"folder"}[identifier];
    item.image=[[NSImage imageWithSystemSymbolName:symbol accessibilityDescription:VIMLocalizedLabel(identifier)] imageWithSymbolConfiguration:[NSImageSymbolConfiguration configurationWithPointSize:24 weight:NSFontWeightRegular]];item.target=self;item.action=@selector(selectSection:);return item;
}
- (void)selectSection:(NSToolbarItem *)sender {
    [self saveDescription];
    [self.window makeFirstResponder:nil];if(self.invalidField){self.window.toolbar.selectedItemIdentifier=self.section;return;}
    self.section=[sender.itemIdentifier isEqual:@"Options"]?kVIMSettingsSectionSharing:sender.itemIdentifier;self.window.toolbar.selectedItemIdentifier=self.section;self.selectedCategory=self.categories.firstObject;[self render];
}
- (NSTextField *)field:(NSString *)key value:(NSString *)value {
    NSTextField *field=[NSTextField textFieldWithString:value];field.identifier=key;field.delegate=self;
    if(![key isEqual:@"Name"])
        [field.widthAnchor constraintEqualToConstant:[key isEqual:@"GuestUsername"]?240:90].active=YES;
    self.fields[key]=field;return field;
}
- (BOOL)toggleValue:(NSString *)key configuration:(NSDictionary *)values {
    if(self.machine.windowsGuest&&VIMIsSharingPreference(key,YES))
        return VIMWindowsPreferenceEnabled(values,key);
    if(values[key])return [values[key] boolValue];
    if([key isEqual:@"RetinaEnabled"]||[key isEqual:@"AutoDisplayScalingEnabled"])
        return self.machine.windowsGuest&&VIMWindowsGuestSupportsLiveHiDPI(self.machine.guest);
    if([key isEqual:@"PassPowerStatus"])return VIMGuestSupportsBatteryPassthrough(self.machine.guest);
    return [@[@"AudioEnabled",@"SSHEnabled",@"FileSharingEnabled",@"ClipboardEnabled",@"RelativeMouseRawInput"] containsObject:key];
}
- (NSButton *)toggle:(NSString *)key title:(NSString *)title {
    NSButton *button=[NSButton checkboxWithTitle:title target:self action:@selector(saveToggle:)];
    button.identifier=key;
    button.state=[self toggleValue:key configuration:self.renderValues?:self.machine.editableConfiguration]
        ?NSControlStateValueOn:NSControlStateValueOff;
    self.fields[key]=button;return button;
}
- (NSButton *)button:(NSString *)title action:(SEL)action {
    return [NSButton buttonWithTitle:title target:self action:action];
}
- (NSView *)general {
    NSString *system=VIMSystemTitleForGuest(self.machine.guest)?:@"Mac OS";
    NSTextField *name=[self field:@"Name" value:self.machine.pendingName?:self.machine.name];
    NSImage *identityImage=VIMGuestProductImage(self.machine.guest)?:
        [NSImage imageNamed:[self.machine.guest stringByAppendingString:@"Roundel"]]?:
        [NSImage imageNamed:[self.machine.guest stringByAppendingString:@"Icon"]]?:NSApp.applicationIconImage;
    NSImageView *mark=[NSImageView imageViewWithImage:identityImage];
    mark.imageScaling=NSImageScaleProportionallyUpOrDown;
    [mark.widthAnchor constraintEqualToConstant:24].active=YES;[mark.heightAnchor constraintEqualToConstant:24].active=YES;
    NSTextField *os=[NSTextField labelWithString:system];
    NSStackView *identity=[NSStackView stackViewWithViews:@[mark,os]];identity.spacing=8;
    NSScrollView *description=[NSScrollView new];description.borderType=NSBezelBorder;description.hasVerticalScroller=YES;description.autohidesScrollers=YES;
    self.descriptionEditor=[[NSTextView alloc] initWithFrame:NSMakeRect(0,0,450,54)];self.descriptionEditor.font=[NSFont systemFontOfSize:13];self.descriptionEditor.richText=NO;
    self.descriptionEditor.textContainerInset=NSMakeSize(4,4);self.descriptionEditor.delegate=self;self.descriptionEditor.string=(self.renderValues?:self.machine.editableConfiguration)[@"Description"]?:@"";
    description.documentView=self.descriptionEditor;self.descriptionEditor.autoresizingMask=NSViewWidthSizable;
    [description.heightAnchor constraintEqualToConstant:58].active=YES;
    NSTextField *descriptionLabel=[NSTextField labelWithString:VIMLocalized(@"settings.description", @"Description:")];
    NSGridView *grid=[NSGridView gridViewWithViews:@[@[NSGridCell.emptyContentView,identity],@[[NSTextField labelWithString:VIMLocalized(@"settings.name", @"Name:")],name],@[descriptionLabel,description]]];
    grid.columnSpacing=8;grid.rowSpacing=12;[grid columnAtIndex:0].xPlacement=NSGridCellPlacementTrailing;[grid columnAtIndex:0].width=80;
    [grid columnAtIndex:1].xPlacement=NSGridCellPlacementFill;[grid rowAtIndex:2].yPlacement=NSGridCellPlacementTop;
    NSGridCell *caption=[grid cellAtColumnIndex:0 rowIndex:2];caption.yPlacement=NSGridCellPlacementNone;
    caption.customPlacementConstraints=@[[descriptionLabel.topAnchor constraintEqualToAnchor:description.topAnchor]];
    NSBox *divider=[NSBox new];divider.boxType=NSBoxSeparator;
    NSView *storage=[self storageOverview];
    NSButton *reveal=[self button:VIMLocalized(@"app.show-in-finder", @"Show in Finder") action:@selector(reveal:)];
    NSButton *move=[self button:VIMLocalized(@"library.move", @"Move…") action:@selector(moveMachine:)];
    BOOL busy=[VIMSession isRunningMachine:self.machine]||[VIMDiskMaintenance isMaintainingPackage:self.machine.URL]||[VIMSnapshotManager isBusyForPackage:self.machine.URL]||[VIMLibraryViewController isMovingPackageURL:self.machine.URL];
    move.enabled=!busy;
    NSTextField *locationLabel=VIMText(VIMLocalized(@"settings.location", @"Location:"),NO);locationLabel.alignment=NSTextAlignmentRight;
    [locationLabel.widthAnchor constraintEqualToConstant:80].active=YES;
    NSStackView *location=[NSStackView stackViewWithViews:@[locationLabel,reveal,move]];location.spacing=8;location.alignment=NSLayoutAttributeFirstBaseline;
    NSStackView *column=VIMColumn(@[grid,divider,storage,location]);column.spacing=16;
    [grid.widthAnchor constraintEqualToAnchor:column.widthAnchor].active=YES;
    [divider.widthAnchor constraintEqualToAnchor:column.widthAnchor].active=YES;
    [storage.widthAnchor constraintEqualToAnchor:column.widthAnchor].active=YES;
    return column;
}
- (NSView *)storageOverview {
    NSString *(^bytes)(uint64_t)=^NSString *(uint64_t value){return self.sizesReady?[NSByteCountFormatter stringFromByteCount:value countStyle:NSByteCountFormatterCountStyleFile]:VIMLocalized(@"settings.calculating", @"Calculating…");};
    NSView *bar=[[VIMStorageDistributionBar alloc] initWithFrame:NSZeroRect];
    NSView *disk=[NSView new],*other=[NSView new];
    NSColor *diskColor=[NSColor colorWithSRGBRed:.29 green:.67 blue:.91 alpha:1],*otherColor=[NSColor colorWithSRGBRed:.73 green:.48 blue:.83 alpha:1];
    disk.wantsLayer=other.wantsLayer=YES;disk.layer.backgroundColor=diskColor.CGColor;other.layer.backgroundColor=otherColor.CGColor;
    for(NSView *part in @[disk,other]){part.translatesAutoresizingMaskIntoConstraints=NO;[bar addSubview:part];}
    CGFloat share=self.diskBytes+self.otherBytes?MAX(.01,MIN(.99,(double)self.diskBytes/(self.diskBytes+self.otherBytes))):.98;
    [NSLayoutConstraint activateConstraints:@[[bar.heightAnchor constraintEqualToConstant:20],[disk.leadingAnchor constraintEqualToAnchor:bar.leadingAnchor],[disk.widthAnchor constraintEqualToAnchor:bar.widthAnchor multiplier:share],
        [disk.topAnchor constraintEqualToAnchor:bar.topAnchor],[disk.bottomAnchor constraintEqualToAnchor:bar.bottomAnchor],[other.leadingAnchor constraintEqualToAnchor:disk.trailingAnchor],
        [other.trailingAnchor constraintEqualToAnchor:bar.trailingAnchor],[other.topAnchor constraintEqualToAnchor:bar.topAnchor],[other.bottomAnchor constraintEqualToAnchor:bar.bottomAnchor]]];
    NSMutableArray *legends=[NSMutableArray new];
    NSArray *colors=@[diskColor,otherColor],*titles=@[VIMLocalized(@"settings.hard-disks", @"Hard Disks"),VIMLocalized(@"ui.miscellaneous", @"Miscellaneous")],*values=@[bytes(self.diskBytes),bytes(self.otherBytes)];
    for(NSUInteger i=0;i<2;i++) {
        NSView *swatch=[NSView new];swatch.wantsLayer=YES;swatch.layer.backgroundColor=[colors[i] CGColor];[swatch.widthAnchor constraintEqualToConstant:11].active=YES;[swatch.heightAnchor constraintEqualToConstant:11].active=YES;
        NSStackView *text=VIMColumn(@[VIMText(titles[i],YES),VIMText(values[i],NO)]);text.spacing=1;
        NSStackView *legend=[NSStackView stackViewWithViews:@[swatch,text]];legend.alignment=NSLayoutAttributeTop;legend.spacing=8;[legends addObject:legend];
    }
    NSStackView *legend=[NSStackView stackViewWithViews:legends];legend.spacing=20;legend.distribution=NSStackViewDistributionFillEqually;
    NSStackView *right=VIMColumn(@[bar,legend]);right.spacing=12;[bar.widthAnchor constraintEqualToAnchor:right.widthAnchor].active=YES;
    [legend.widthAnchor constraintEqualToAnchor:right.widthAnchor].active=YES;
    NSTextField *total=VIMText([NSString stringWithFormat:VIMLocalized(@"settings.total-size", @"Total size\n%@"),bytes(self.diskBytes+self.otherBytes)],NO);total.alignment=NSTextAlignmentRight;[total.widthAnchor constraintEqualToConstant:80].active=YES;
    NSStackView *row=[NSStackView stackViewWithViews:@[total,right]];row.alignment=NSLayoutAttributeTop;row.spacing=8;[right.widthAnchor constraintEqualToAnchor:row.widthAnchor constant:-88].active=YES;return row;
}
- (NSView *)hardware {
    NSDictionary *c=self.renderValues?:self.machine.editableConfiguration;
    NSString *category=[self resolvedCategory];
    if([category isEqual:kVIMSettingsCategoryCPUMemory]) {
#if defined(__arm64__)
        BOOL appleSilicon=YES;
#else
        BOOL appleSilicon=NO;
#endif
        NSUInteger maxCores=VIMMaximumProcessorCount(c,appleSilicon);
        NSUInteger maxMemoryMiB=VIMMaximumMemoryMiB(c,appleSilicon);
        BOOL isXP=VIMIsXPWindowsGuest(self.machine.guest);
        NSUInteger recCores=MIN(self.machine.windowsGuest?VIMWindowsDefaultCPUCount(self.machine.guest,c):(NSUInteger)4,maxCores);
        NSPopUpButton *cpu=[NSPopUpButton new];cpu.identifier=@"CPUCount";cpu.target=self;cpu.action=@selector(processorsChanged:);
        for(NSUInteger i=1;i<=maxCores;i++)[cpu addItemWithTitle:[NSString stringWithFormat:@"%lu%@",(unsigned long)i,i==recCores?VIMLocalized(@"ui.recommended", @" (Recommended)"):@""]];
        [cpu selectItemAtIndex:MIN((NSInteger)maxCores-1,MAX(0,[c[@"CPUCount"] integerValue]-1))];[cpu.widthAnchor constraintEqualToConstant:170].active=YES;self.fields[@"CPUCount"]=cpu;
        NSTextField *memory=[self field:@"MemoryMiB" value:[c[@"MemoryMiB"] stringValue]];self.memoryValue=memory;
        NSStepper *stepper=[NSStepper new];stepper.minValue=isXP?512:1024;stepper.maxValue=maxMemoryMiB;stepper.increment=isXP?512:1024;stepper.doubleValue=MIN(memory.doubleValue,(double)maxMemoryMiB);stepper.target=self;stepper.action=@selector(memoryStepped:);
        self.memoryStepper=stepper;
        NSStackView *memoryRow=[NSStackView stackViewWithViews:@[memory,[NSTextField labelWithString:@"MB"],stepper]];memoryRow.spacing=4;
        double maxGiB=MAX(1.0,(double)maxMemoryMiB/1024.0);
        double maxX=log2(maxGiB);
        double currentPos=VIMMemorySliderPositionForMiB((NSUInteger)MAX(1024.0,memory.doubleValue),maxMemoryMiB);
        self.memorySlider=[NSSlider sliderWithValue:currentPos minValue:0 maxValue:MAX(0.001,maxX) target:self action:@selector(memorySlid:)];
        self.memorySlider.continuous=YES;
        self.memorySlider.allowsTickMarkValuesOnly=NO;
        self.memorySlider.numberOfTickMarks=(maxX>0.0&&fabs(maxX-round(maxX))<1e-4)?(NSInteger)llround(maxX)+1:0;
        self.memorySlider.accessibilityLabel=VIMLocalized(@"settings.memory-allocation-in-gigabytes", @"Memory allocation in gigabytes");
        [self.memorySlider.widthAnchor constraintEqualToConstant:330].active=YES;
        NSView *ticks=VIMMemoryLogTickAxis(maxMemoryMiB,330);
        NSMutableArray *colViews=[NSMutableArray arrayWithObjects:memoryRow,self.memorySlider,ticks,nil];
        if(isXP) {
            NSTextField *xpMemNote=VIMText(@"32-bit Windows XP requires a PAE-patched kernel above 3 GB (Windows XP x64 recognizes >3 GB natively).",NO);
            xpMemNote.textColor=NSColor.secondaryLabelColor;
            xpMemNote.font=[NSFont systemFontOfSize:11];
            [xpMemNote.widthAnchor constraintEqualToConstant:280].active=YES;
            [colViews addObject:xpMemNote];
        }
        NSStackView *memoryColumn=VIMColumn(colViews);memoryColumn.spacing=10;
        NSPopUpButton *backend=[NSPopUpButton new];
        backend.autoenablesItems=NO;backend.identifier=@"CPUBackend";backend.accessibilityLabel=VIMLocalized(@"settings.cpu.backend.label", @"CPU backend");
        backend.target=self;backend.action=@selector(cpuBackendChanged:);
        [backend addItemsWithTitles:appleSilicon?@[
            VIMLocalized(@"settings.cpu.backend.hybrid", @"Hybrid Hypervisor"),
            VIMLocalized(@"settings.cpu.backend.tcg", @"TCG Emulation")]:@[
            VIMLocalized(@"settings.cpu.backend.hvf", @"Hypervisor")]];
        [backend selectItemAtIndex:VIMCPUUsesEmulation(c,appleSilicon)?1:0];
        backend.enabled=YES;
        backend.toolTip=!appleSilicon?nil:VIMLocalized(@"vimmachinesettings.uses-emulation-for-unsupported-code-changes-apply-after-restart", @"Uses emulation for unsupported code. Changes apply after restart.");
        [backend.widthAnchor constraintEqualToConstant:MAX(170,backend.intrinsicContentSize.width)].active=YES;
        NSMutableArray *rows=[@[
            @[[NSTextField labelWithString:VIMLocalized(@"settings.processors", @"Processors:")],cpu],
            @[[NSTextField labelWithString:VIMLocalized(@"settings.memory", @"Memory:")],memoryColumn],
            @[[NSTextField labelWithString:VIMLocalized(@"vimmachinesettings.cpu-backend", @"CPU Backend:")],backend]] mutableCopy];
        if(appleSilicon&&!VIMCPUUsesEmulation(c,appleSilicon)) {
            NSString *mode=VIMX87Mode(c);
            NSPopUpButton *x87Mode=[NSPopUpButton new];
            x87Mode.autoenablesItems=NO;x87Mode.identifier=@"X87Mode";
            x87Mode.accessibilityLabel=VIMLocalized(@"settings.cpu.x87-mode.label", @"x87 floating-point mode");
            x87Mode.target=self;x87Mode.action=@selector(x87ModeChanged:);
            [x87Mode addItemsWithTitles:@[
                VIMLocalized(@"settings.cpu.x87-mode.accurate", @"Accurate (Strict 80-bit)"),
                VIMLocalized(@"settings.cpu.x87-mode.balanced", @"Balanced (Standard)"),
                VIMLocalized(@"settings.cpu.x87-mode.fast", @"High Performance (Fast x87)")]];
            NSInteger modeIndex=[@[@"accurate",@"balanced",@"fast"] indexOfObject:mode];
            [x87Mode selectItemAtIndex:modeIndex==NSNotFound?1:modeIndex];
            x87Mode.toolTip=VIMLocalized(@"settings.cpu.x87-mode.tooltip", @"Controls x87 floating-point precision. Applies after restart.");
            [x87Mode.widthAnchor constraintEqualToConstant:MAX(170,x87Mode.intrinsicContentSize.width)].active=YES;
            NSString *helpCopy=[mode isEqual:@"accurate"]?VIMLocalized(@"settings.cpu.x87-mode.help.accurate", @"Full 80-bit precision for compatibility."):
                ([mode isEqual:@"fast"]?VIMLocalized(@"settings.cpu.x87-mode.help.fast", @"Fastest performance using 64-bit math."):
                VIMLocalized(@"settings.cpu.x87-mode.help.balanced", @"Balances speed and precision."));
            NSTextField *x87Help=VIMText(helpCopy,NO);
            x87Help.font=[NSFont systemFontOfSize:11];
            [x87Help.widthAnchor constraintEqualToConstant:310].active=YES;
            NSStackView *x87Column=VIMColumn(@[x87Mode,x87Help]);x87Column.spacing=3;
            [rows addObject:@[[NSTextField labelWithString:VIMLocalized(@"settings.cpu.x87-mode.title", @"x87 Mode:")],x87Column]];
        }
        NSGridView *grid=[NSGridView gridViewWithViews:rows];
        grid.columnSpacing=12;grid.rowSpacing=16;[grid columnAtIndex:0].xPlacement=NSGridCellPlacementTrailing;[grid columnAtIndex:1].xPlacement=NSGridCellPlacementLeading;[grid rowAtIndex:1].yPlacement=NSGridCellPlacementTop;
        NSMutableArray *views=[NSMutableArray arrayWithObject:grid];
        NSTextField *credit=nil;
        if(appleSilicon&&!VIMCPUUsesEmulation(c,appleSilicon)) {
            NSString *copy=VIMLocalized(@"vimmachinesettings.hybrid-hypervisor-is-invented-by-sam-henri-gold-the", @"Hybrid Hypervisor is developed by Sam Henri Gold.");
            credit=VIMText(copy,NO);credit.selectable=YES;credit.allowsEditingTextAttributes=YES;
            NSMutableAttributedString *text=[[NSMutableAttributedString alloc] initWithString:copy
                attributes:@{NSFontAttributeName:credit.font,NSForegroundColorAttributeName:credit.textColor,NSUnderlineStyleAttributeName:@0}];
            [text addAttribute:NSLinkAttributeName value:[NSURL URLWithString:@"https://samhenri.gold"] range:[copy rangeOfString:@"Sam Henri Gold"]];
            credit.attributedStringValue=text;[views addObject:credit];
        }
        [views addObject:VIMText(VIMLocalized(@"settings.changes-take-effect-the-next-time-this-virtual-mac-starts", @"Changes take effect the next time this virtual machine starts."),NO)];
        NSStackView *column=VIMColumn(views);column.spacing=12;
        if(credit)[credit.widthAnchor constraintEqualToAnchor:column.widthAnchor].active=YES;
        return column;
    }
    if([category isEqual:kVIMSettingsCategoryGraphics]) {
        NSMutableArray *rows=[NSMutableArray new];
        if(self.machine.windowsGuest) {
            VIMWindowsCapabilities winCaps=VIMWindowsCapabilitiesForConfiguration(self.machine.guest,c);
            BOOL retinaOn=VIMWindowsRetinaEnabled(c);
            NSButton *retinaCheck=[NSButton checkboxWithTitle:VIMLocalized(@"settings.graphics.retina-full-resolution", @"Use Retina display resolution") target:self action:@selector(windowsRetinaChanged:)];
            retinaCheck.identifier=@"RetinaEnabled";
            retinaCheck.state=(winCaps.hasWDDM&&retinaOn)?NSControlStateValueOn:NSControlStateValueOff;
            retinaCheck.enabled=winCaps.hasWDDM;
            self.fields[@"RetinaEnabled"]=retinaCheck;

            BOOL autoScaleOn=VIMWindowsAutoDisplayScalingEnabled(c);
            NSButton *autoScaleCheck=[NSButton checkboxWithTitle:VIMLocalized(@"settings.graphics.windows-auto-scaling", @"Automatically adjust Windows interface size") target:self action:@selector(autoDisplayScalingChanged:)];
            autoScaleCheck.identifier=@"AutoDisplayScalingEnabled";
            autoScaleCheck.state=(winCaps.hasWDDM&&autoScaleOn)?NSControlStateValueOn:NSControlStateValueOff;
            autoScaleCheck.enabled=winCaps.hasWDDM;
            self.fields[@"AutoDisplayScalingEnabled"]=autoScaleCheck;

            NSString *scaleNoteText=!winCaps.hasWDDM?
                VIMLocalized(@"settings.graphics.windows-auto-scaling-note-legacy", @"Requires Windows Vista or later."):
                (winCaps.supports200PercentHiDPI?
                    VIMLocalized(@"settings.graphics.windows-auto-scaling-note-200", @"Matches Retina scaling (up to 200%). Applies after sign-in or restart."):
                    VIMLocalized(@"settings.graphics.windows-auto-scaling-note", @"Uses 150% Windows scaling on Retina displays. Applies after sign-in or restart."));
            NSTextField *autoScaleNote=VIMText(scaleNoteText,NO);
            autoScaleNote.font=[NSFont systemFontOfSize:11];
            NSView *autoScalePair=[NSView new];
            for(NSView *view in @[autoScaleCheck,autoScaleNote]){view.translatesAutoresizingMaskIntoConstraints=NO;[autoScalePair addSubview:view];}
            [NSLayoutConstraint activateConstraints:@[
                [autoScaleCheck.topAnchor constraintEqualToAnchor:autoScalePair.topAnchor],
                [autoScaleCheck.leadingAnchor constraintEqualToAnchor:autoScalePair.leadingAnchor],
                [autoScaleCheck.trailingAnchor constraintLessThanOrEqualToAnchor:autoScalePair.trailingAnchor],
                [autoScaleNote.topAnchor constraintEqualToAnchor:autoScaleCheck.bottomAnchor constant:2],
                [autoScaleNote.leadingAnchor constraintEqualToAnchor:autoScalePair.leadingAnchor constant:20],
                [autoScaleNote.widthAnchor constraintEqualToConstant:290],
                [autoScaleNote.trailingAnchor constraintEqualToAnchor:autoScalePair.trailingAnchor],
                [autoScaleNote.bottomAnchor constraintEqualToAnchor:autoScalePair.bottomAnchor]]];

            NSButton *autoFit=[self toggle:@"AutoFitEnabled" title:VIMLocalized(@"settings.auto-fit-window-resolution", @"Auto-fit resolution to window size")];

            NSStackView *displayStack=VIMColumn(@[retinaCheck,autoScalePair,autoFit]);displayStack.spacing=4;
            [rows addObject:@[[NSTextField labelWithString:VIMLocalized(@"settings.resolution", @"Resolution:")],displayStack]];
        } else {
            NSMutableArray *views=[NSMutableArray new];
            NSArray *modes=@[@"space",@"retina",@"scaled"],*titles=@[VIMLocalized(@"settings.more-space", @"More Space"),VIMLocalized(@"settings.best-for-retina-display", @"Best for Retina display"),VIMLocalized(@"ui.scaled", @"Scaled")];
            NSArray *descriptions=@[VIMLocalized(@"settings.graphics-at-full-retina-resolution-text-and-interface-are-small", @"Graphics at full Retina resolution. Text and interface are small."),@"",VIMLocalized(@"settings.graphics-scaled-to-full-size", @"Graphics scaled to full size.")];
            for(NSUInteger i=0;i<modes.count;i++) {
                if(i==1&&!VIMGuestSupportsRetinaDisplay(c))continue;
                NSButton *option=[NSButton radioButtonWithTitle:titles[i] target:self action:@selector(retinaChanged:)];option.tag=i;
                option.state=[VIMDisplayMode(c) isEqual:modes[i]];
                if(![descriptions[i] length]){[views addObject:option];continue;}
                NSString *copy=i==0&&!VIMGuestSupportsRetinaDisplay(c)?VIMLocalized(@"settings.graphics-at-full-display-resolution-text-and-interface-are-small", @"Graphics at full display resolution. Text and interface are small."):descriptions[i];
                NSTextField *description=VIMText(copy,NO);
                NSView *pair=[NSView new];
                for(NSView *view in @[option,description]){view.translatesAutoresizingMaskIntoConstraints=NO;[pair addSubview:view];}
                [NSLayoutConstraint activateConstraints:@[[option.topAnchor constraintEqualToAnchor:pair.topAnchor],
                    [option.leadingAnchor constraintEqualToAnchor:pair.leadingAnchor],
                    [description.leadingAnchor constraintEqualToAnchor:pair.leadingAnchor constant:20],
                    [description.topAnchor constraintEqualToAnchor:option.bottomAnchor constant:4],
                    [description.widthAnchor constraintEqualToConstant:265],
                    [description.trailingAnchor constraintEqualToAnchor:pair.trailingAnchor],
                    [description.bottomAnchor constraintEqualToAnchor:pair.bottomAnchor]]];[views addObject:pair];
            }
            NSStackView *options=VIMColumn(views);options.spacing=12;
            [rows addObject:@[[NSTextField labelWithString:VIMLocalized(@"settings.resolution", @"Resolution:")],options]];
        }

        NSPopUpButton *filter=[NSPopUpButton new];
        NSString *currentFilterPref=VIMDisplayScalingFilterPreference(c);
        BOOL metalFXSupported=[VIMMetalView supportsMetalFXScaling];
        NSString *autoFilter=VIMAutomaticDisplayScalingFilter(c,metalFXSupported);
        NSString *effectiveFilter=VIMEffectiveDisplayScalingFilter(c,metalFXSupported);
        BOOL showMetalFX=metalFXSupported||[currentFilterPref isEqual:@"metalfx"]||[effectiveFilter isEqual:@"metalfx"]||[autoFilter isEqual:@"metalfx"];
        NSString *autoFilterTitle=[autoFilter isEqual:@"nearest"]?VIMLocalized(@"settings.nearest-neighbor", @"Nearest Neighbor"):
            ([autoFilter isEqual:@"metalfx"]?VIMLocalized(@"settings.scaling-filter.metalfx", @"MetalFX"):
            ([autoFilter isEqual:@"fsr1"]?VIMLocalized(@"settings.scaling-filter.fsr1", @"FSR 1.0"):VIMLocalized(@"ui.linear", @"Linear")));
        [filter addItemWithTitle:[NSString stringWithFormat:VIMLocalized(@"settings.scaling-filter.auto", @"Automatic (%@)"),autoFilterTitle]];
        filter.lastItem.representedObject=@"auto";
        [filter addItemWithTitle:VIMLocalized(@"settings.nearest-neighbor", @"Nearest Neighbor")];
        filter.lastItem.representedObject=@"nearest";
        [filter addItemWithTitle:VIMLocalized(@"ui.linear", @"Linear")];
        filter.lastItem.representedObject=@"linear";
        if(showMetalFX) {
            [filter addItemWithTitle:VIMLocalized(@"settings.scaling-filter.metalfx", @"MetalFX")];
            filter.lastItem.representedObject=@"metalfx";
        }
        [filter addItemWithTitle:VIMLocalized(@"settings.scaling-filter.fsr1", @"FSR 1.0")];
        filter.lastItem.representedObject=@"fsr1";
        for(NSMenuItem *item in filter.itemArray)if([item.representedObject isEqual:currentFilterPref])[filter selectItem:item];
        filter.target=self;filter.action=@selector(scalingFilterChanged:);
        if(self.machine.windowsGuest) {
            filter.toolTip=VIMLocalized(@"settings.scaling-filter.windows-auto-tooltip", @"Automatically chooses the best scaling filter for your display and Windows version.");
        }
        [rows addObject:@[[NSTextField labelWithString:VIMLocalized(@"settings.scaling-filter", @"Scaling Filter:")],filter]];

        if([effectiveFilter isEqual:@"metalfx"]||[currentFilterPref isEqual:@"metalfx"]) {
            NSInteger sharpness=VIMDisplayMetalFXSharpness(c);
            self.metalFXSharpnessSlider=[NSSlider sliderWithValue:(double)sharpness minValue:0 maxValue:100 target:self action:@selector(metalFXSharpnessSlid:)];
            self.metalFXSharpnessSlider.continuous=YES;
            self.metalFXSharpnessSlider.accessibilityLabel=VIMLocalized(@"settings.metalfx-sharpness.label", @"MetalFX Sharpness");
            [self.metalFXSharpnessSlider.widthAnchor constraintEqualToConstant:230].active=YES;
            self.metalFXSharpnessValue=[NSTextField labelWithString:[NSString stringWithFormat:VIMLocalized(@"settings.metalfx-sharpness.percent", @"%ld%%"),(long)sharpness]];
            self.metalFXSharpnessValue.font=[NSFont monospacedDigitSystemFontOfSize:13 weight:NSFontWeightRegular];
            [self.metalFXSharpnessValue.widthAnchor constraintEqualToConstant:44].active=YES;
            NSStackView *sliderRow=[NSStackView stackViewWithViews:@[self.metalFXSharpnessSlider,self.metalFXSharpnessValue]];
            sliderRow.spacing=8;sliderRow.alignment=NSLayoutAttributeCenterY;
            NSTextField *sharpHelp=VIMText(VIMLocalized(@"settings.metalfx-sharpness.help", @"40% recommended for crisp text."),NO);
            sharpHelp.font=[NSFont systemFontOfSize:11];
            [sharpHelp.widthAnchor constraintEqualToConstant:310].active=YES;
            NSStackView *sharpCol=VIMColumn(@[sliderRow,sharpHelp]);sharpCol.spacing=3;
            [rows addObject:@[[NSTextField labelWithString:VIMLocalized(@"settings.metalfx-sharpness", @"MetalFX Sharpness:")],sharpCol]];
            self.fsrSharpnessSlider=nil;self.fsrSharpnessValue=nil;
        } else if([effectiveFilter isEqual:@"fsr1"]||[currentFilterPref isEqual:@"fsr1"]) {
            NSInteger sharpness=VIMDisplayFSRSharpness(c);
            self.fsrSharpnessSlider=[NSSlider sliderWithValue:(double)sharpness minValue:0 maxValue:100 target:self action:@selector(fsrSharpnessSlid:)];
            self.fsrSharpnessSlider.continuous=YES;
            self.fsrSharpnessSlider.accessibilityLabel=VIMLocalized(@"settings.fsr-sharpness.label", @"FSR Sharpness");
            [self.fsrSharpnessSlider.widthAnchor constraintEqualToConstant:230].active=YES;
            self.fsrSharpnessValue=[NSTextField labelWithString:[NSString stringWithFormat:VIMLocalized(@"settings.metalfx-sharpness.percent", @"%ld%%"),(long)sharpness]];
            self.fsrSharpnessValue.font=[NSFont monospacedDigitSystemFontOfSize:13 weight:NSFontWeightRegular];
            [self.fsrSharpnessValue.widthAnchor constraintEqualToConstant:44].active=YES;
            NSStackView *sliderRow=[NSStackView stackViewWithViews:@[self.fsrSharpnessSlider,self.fsrSharpnessValue]];
            sliderRow.spacing=8;sliderRow.alignment=NSLayoutAttributeCenterY;
            NSTextField *sharpHelp=VIMText(VIMLocalized(@"settings.fsr-sharpness.help", @"Higher values increase edge sharpening."),NO);
            sharpHelp.font=[NSFont systemFontOfSize:11];
            [sharpHelp.widthAnchor constraintEqualToConstant:310].active=YES;
            NSStackView *sharpCol=VIMColumn(@[sliderRow,sharpHelp]);sharpCol.spacing=3;
            [rows addObject:@[[NSTextField labelWithString:VIMLocalized(@"settings.fsr-sharpness", @"FSR Sharpness:")],sharpCol]];
            self.metalFXSharpnessSlider=nil;self.metalFXSharpnessValue=nil;
        } else {
            self.metalFXSharpnessSlider=nil;self.metalFXSharpnessValue=nil;
            self.fsrSharpnessSlider=nil;self.fsrSharpnessValue=nil;
        }

        NSPopUpButton *refreshPopup=nil;
        NSMutableArray *gpuRows=nil;
        if(self.machine.windowsGuest) {
            VIMWindowsCapabilities winCaps=VIMWindowsCapabilitiesForConfiguration(self.machine.guest,c);
            uint32_t detectedMHz=60000u;
            VIMScreenRefreshPeriodNs(self.window.screen?:NSScreen.mainScreen,&detectedMHz);
            NSUInteger detectedHz=(detectedMHz+500)/1000;
            refreshPopup=[NSPopUpButton new];
            NSArray *rateKeys=@[@"auto",@"60",@"75",@"90",@"120",@"144"];
            for(NSString *rk in rateKeys) {
                NSString *title=[rk isEqual:@"auto"]?
                    [NSString stringWithFormat:VIMLocalized(@"settings.refresh-rate.auto", @"Automatic (%lu Hz)"),(unsigned long)detectedHz]:
                    [NSString stringWithFormat:@"%@ Hz",rk];
                [refreshPopup addItemWithTitle:title];
                refreshPopup.lastItem.representedObject=rk;
            }
            NSString *currentRate=VIMDisplayRefreshRatePreference(c);
            for(NSMenuItem *item in refreshPopup.itemArray)if([item.representedObject isEqual:currentRate])[refreshPopup selectItem:item];
            refreshPopup.target=self;refreshPopup.action=@selector(refreshRateChanged:);
            [rows addObject:@[[NSTextField labelWithString:VIMLocalized(@"settings.refresh-rate", @"Refresh Rate:")],refreshPopup]];

            VIMRefreshPreview *preview=[[VIMRefreshPreview alloc] initWithFrame:NSZeroRect];
            NSInteger hostHz=VIMHostRefreshRate(self.window.screen?:NSScreen.mainScreen);
            preview.rate=[currentRate isEqual:@"auto"]?hostHz:currentRate.integerValue;
            __weak typeof(self) weakSelf=self;
            preview.screenChanged=^{
                typeof(self) s=weakSelf;
                if(!s||!s.refreshPreview)return;
                NSString *configured=VIMDisplayRefreshRatePreference(s.machine.editableConfiguration);
                if([configured isEqual:@"auto"])
                    s.refreshPreview.rate=VIMHostRefreshRate(s.window.screen?:NSScreen.mainScreen);
            };
            self.refreshPreview=preview;
            NSButton *adaptiveBox=[self toggle:@"DisplayAdaptiveRefresh" title:VIMLocalized(@"settings.adaptive-refresh", @"Adaptive refresh rate (VRR)")];
            adaptiveBox.target=self;adaptiveBox.action=@selector(adaptiveRefreshChanged:);
            [preview.widthAnchor constraintEqualToConstant:280].active=YES;
            [rows addObject:@[NSGridCell.emptyContentView,preview]];
            [rows addObject:@[NSGridCell.emptyContentView,adaptiveBox]];
            NSPopUpButton *gpuPopup=[NSPopUpButton new];
            NSArray *gpuValues=@[@"vmware-svga",@"virtio-gpu",@"vga"];
            NSArray *gpuTitles=@[
                VIMLocalized(@"settings.gpu.vmware-svga", @"VMware SVGA 3D (DXVK)"),
                VIMLocalized(@"settings.gpu.virtio-gpu", @"VirtIO GPU 3D (Neptune)"),
                VIMLocalized(@"settings.gpu.vga", @"Standard VGA")];
            [gpuPopup addItemsWithTitles:gpuTitles];
            NSString *curGPU=VIMEffectiveWindowsGPU(c,@{});
            NSUInteger gpuIdx=[gpuValues indexOfObject:curGPU];
            [gpuPopup selectItemAtIndex:gpuIdx!=NSNotFound?gpuIdx:0];
            gpuPopup.target=self;gpuPopup.action=@selector(windowsGPUChanged:);
            NSView *dxBackendView=nil;
            NSPopUpButton *dxBackendPopup=nil;
            NSView *vramRowView=nil;
            NSPopUpButton *vramPopup=nil;
            if([curGPU isEqual:@"virtio-gpu"]) {
                dxBackendPopup=[NSPopUpButton new];
                NSArray *dxValues=@[@"auto",@"dxmt",@"d3dmetal"];
                NSArray *dxTitles=@[
                    VIMLocalized(@"settings.gpu.dx-auto", @"Automatic"),
                    @"DXMT",
                    @"D3DMetal"];
                [dxBackendPopup addItemsWithTitles:dxTitles];
                NSString *curDX=VIMEffectiveVirtIOGPUBackend(c,@{});
                NSUInteger dxIdx=[dxValues indexOfObject:curDX];
                [dxBackendPopup selectItemAtIndex:dxIdx!=NSNotFound?dxIdx:0];
                dxBackendPopup.target=self;dxBackendPopup.action=@selector(virtioDXBackendChanged:);

                NSButton *d3dSetupBtn=[NSButton buttonWithTitle:VIMLocalized(@"settings.directx-backend.setup-button", @"Configure…")
                                                         target:self
                                                         action:@selector(openD3DMetalSetup:)];
                d3dSetupBtn.bezelStyle=NSBezelStyleRounded;
                d3dSetupBtn.toolTip=VIMLocalized(@"settings.directx-backend.setup-tooltip", @"Open Apple D3DMetal Setup…");
                NSStackView *dxRow=[NSStackView stackViewWithViews:@[dxBackendPopup,d3dSetupBtn]];
                dxRow.spacing=8;dxRow.alignment=NSLayoutAttributeFirstBaseline;

                VIMD3DMetalValidationResult *d3dmStatus=[VIMD3DMetalManager validateConfiguredFramework];
                NSString *hintText=nil;
                NSString *hintTip=nil;
                NSColor *hintColor=NSColor.secondaryLabelColor;
                if([curDX isEqual:@"d3dmetal"]||[curDX isEqual:@"auto"]) {
                    if(d3dmStatus.valid) {
                        hintText=[NSString stringWithFormat:VIMLocalized(@"settings.directx-backend.hint-ready", @"D3DMetal %@ ready."),d3dmStatus.displayVersion];
                        hintColor=NSColor.systemGreenColor;
                    } else if([curDX isEqual:@"d3dmetal"]) {
                        hintText=VIMLocalized(@"settings.directx-backend.hint-missing", @"Not configured (requires D3DMetal 4.0b4+ on macOS 27+; falls back to DXMT).");
                        hintTip=d3dmStatus.failureReason;
                        hintColor=NSColor.systemOrangeColor;
                    } else {
                        hintText=VIMLocalized(@"settings.directx-backend.hint-auto-dxmt", @"Uses D3DMetal 4.0b4+ if configured, otherwise built-in DXMT.");
                        hintTip=d3dmStatus.failureReason;
                    }
                } else {
                    hintText=VIMLocalized(@"settings.directx-backend.hint-dxmt", @"Built-in DirectX 9–11 backend.");
                }
                NSTextField *dxHint=VIMText(hintText,NO);
                dxHint.font=[NSFont systemFontOfSize:11];
                dxHint.textColor=hintColor;
                dxHint.toolTip=hintTip;
                [dxHint.widthAnchor constraintEqualToConstant:300].active=YES;
                NSStackView *dxCol=VIMColumn(@[dxRow,dxHint]);
                dxCol.spacing=4;
                dxBackendView=dxCol;

                BOOL is32BitWin=VIMWindowsIs32BitGuest(self.machine.guest,c);
                NSUInteger hostMemMiB=VIMWindowsHostPhysicalMemoryMiB();
                NSUInteger maxVRAM=VIMWindowsMaxVRAMMiBForHostMemory(self.machine.guest,c,hostMemMiB);
                NSUInteger effectiveVRAM=VIMWindowsEffectiveVRAMMiBForHostMemory(self.machine.guest,c,hostMemMiB,@{});
                vramPopup=[NSPopUpButton new];
                vramPopup.autoenablesItems=NO;
                vramPopup.accessibilityLabel=VIMLocalized(@"settings.vram.label", @"Video Memory");
                for(NSNumber *mib in @[@2048,@4096,@8192]) {
                    if(mib.unsignedIntegerValue>maxVRAM)continue;
                    [vramPopup addItemWithTitle:[NSString stringWithFormat:@"%lu GB",(unsigned long)(mib.unsignedIntegerValue/1024)]];
                    vramPopup.lastItem.representedObject=mib;
                }
                BOOL selectedVRAM=NO;
                for(NSMenuItem *item in vramPopup.itemArray) {
                    if([item.representedObject unsignedIntegerValue]==effectiveVRAM) {
                        [vramPopup selectItem:item];selectedVRAM=YES;break;
                    }
                }
                if(!selectedVRAM&&vramPopup.numberOfItems>0) {
                    if(effectiveVRAM>maxVRAM&&(effectiveVRAM%1024)==0) {
                        [vramPopup addItemWithTitle:[NSString stringWithFormat:@"%lu GB",(unsigned long)(effectiveVRAM/1024)]];
                        vramPopup.lastItem.representedObject=@(effectiveVRAM);
                        vramPopup.lastItem.enabled=NO;
                        [vramPopup selectItem:vramPopup.lastItem];
                    } else {
                        [vramPopup selectItemAtIndex:vramPopup.numberOfItems-1];
                    }
                }
                vramPopup.enabled=!is32BitWin&&maxVRAM>2048;
                vramPopup.target=self;vramPopup.action=@selector(windowsVRAMChanged:);
                NSString *vramHintText=is32BitWin
                    ?VIMLocalized(@"settings.vram.hint-x86", @"32-bit Windows is limited to 2 GB VRAM.")
                    :(maxVRAM<=2048
                        ?VIMLocalized(@"settings.vram.hint-vista", @"Windows Vista is limited to 2 GB VRAM for Aero Glass compatibility.")
                        :(maxVRAM>=8192
                            ?VIMLocalized(@"settings.vram.hint-x64", @"Allocated as needed. 4–8 GB recommended for 3D games.")
                            :VIMLocalized(@"settings.vram.hint-x64-4gb", @"Allocated as needed. 4 GB recommended for 3D games.")));
                NSTextField *vramHint=VIMText(vramHintText,NO);
                vramHint.font=[NSFont systemFontOfSize:11];
                vramHint.textColor=NSColor.secondaryLabelColor;
                [vramHint.widthAnchor constraintEqualToConstant:300].active=YES;
                NSStackView *vramCol=VIMColumn(@[vramPopup,vramHint]);
                vramCol.spacing=4;
                vramRowView=vramCol;
            }
            gpuRows=[NSMutableArray arrayWithObject:@[[NSTextField labelWithString:VIMLocalized(@"settings.graphics-adapter", @"Graphics Adapter:")],gpuPopup]];
            if(dxBackendView)
                [gpuRows addObject:@[[NSTextField labelWithString:VIMLocalized(@"settings.gpu.dx-backend", @"DirectX Backend:")],dxBackendView]];
            if(vramRowView)
                [gpuRows addObject:@[[NSTextField labelWithString:VIMLocalized(@"settings.vram.title", @"Video Memory:")],vramRowView]];
            if([curGPU isEqual:@"virtio-gpu"]&&winCaps.hasWDDM)
                [gpuRows addObject:@[NSGridCell.emptyContentView,[self button:VIMLocalized(@"session.install-virtio-gpu-drivers", @"Install VirtIO GPU Drivers") action:@selector(installVirtIOGPUDrivers:)]]];
        }
        NSPopUpButton *renderer=nil;
        if([self.machine.guest isEqual:@"mojave"]) {
            renderer=[NSPopUpButton new];
            [renderer addItemsWithTitles:@[VIMLocalized(@"settings.opengl.passthrough", @"Passthrough OpenGL"),VIMLocalized(@"vimmachinesettings.apple-64-bit-only", @"Apple (64-bit only)")]];
            [renderer selectItemAtIndex:[c[@"PassthroughOpenGLEnabled"]?:@YES boolValue]?0:1];
            renderer.target=self;renderer.action=@selector(openGLRendererChanged:);renderer.accessibilityLabel=VIMLocalized(@"settings.opengl-renderer", @"OpenGL renderer");
            [rows addObject:@[[NSTextField labelWithString:VIMLocalized(@"settings.opengl", @"OpenGL:")],renderer]];
        }
        NSGridView *grid=[NSGridView gridViewWithViews:rows];
        // The grid must own both controls before their cross-view constraint.
        if(renderer)[renderer.widthAnchor constraintEqualToAnchor:filter.widthAnchor].active=YES;
        if(refreshPopup)[refreshPopup.widthAnchor constraintEqualToAnchor:filter.widthAnchor].active=YES;
        grid.columnSpacing=12;grid.rowSpacing=self.machine.windowsGuest?8:16;
        [grid columnAtIndex:0].xPlacement=NSGridCellPlacementTrailing;
        [grid columnAtIndex:1].xPlacement=NSGridCellPlacementLeading;
        if(gpuRows.count) {
            NSTextField *displayHeading=VIMText(VIMLocalized(@"settings.graphics.section-display", @"Display"),YES);
            displayHeading.font=[NSFont systemFontOfSize:12 weight:NSFontWeightSemibold];
            NSBox *sectionDivider=[NSBox new];sectionDivider.boxType=NSBoxSeparator;
            NSTextField *gpuHeading=VIMText(VIMLocalized(@"settings.graphics.section-3d", @"3D Graphics"),YES);
            gpuHeading.font=[NSFont systemFontOfSize:12 weight:NSFontWeightSemibold];
            NSGridView *gpuGrid=[NSGridView gridViewWithViews:gpuRows];
            gpuGrid.columnSpacing=12;gpuGrid.rowSpacing=8;
            [gpuGrid columnAtIndex:0].xPlacement=NSGridCellPlacementTrailing;
            [gpuGrid columnAtIndex:1].xPlacement=NSGridCellPlacementLeading;
            NSTextField *footer=VIMText(VIMLocalized(@"settings.graphics.windows-footer", @"Display changes apply immediately; 3D Graphics changes apply after restart."),NO);
            footer.font=[NSFont systemFontOfSize:11];
            NSStackView *column=VIMColumn(@[displayHeading,grid,sectionDivider,gpuHeading,gpuGrid,footer]);
            column.spacing=8;
            [column setCustomSpacing:4 afterView:displayHeading];
            [column setCustomSpacing:10 afterView:grid];
            [column setCustomSpacing:4 afterView:gpuHeading];
            [sectionDivider.widthAnchor constraintEqualToAnchor:column.widthAnchor].active=YES;
            [footer.widthAnchor constraintEqualToAnchor:column.widthAnchor].active=YES;
            return column;
        }
        NSTextField *footer=VIMText(self.machine.windowsGuest?
            VIMLocalized(@"settings.graphics.windows-footer-display-only", @"Display changes apply immediately."):
            VIMLocalized(@"vimmachinesettings.changes-apply-after-restart-the-scaling-filter-applies-immediately", @"Changes apply after restart. The scaling filter applies immediately."),NO);
        footer.font=[NSFont systemFontOfSize:11];
        NSStackView *column=VIMColumn(@[grid,footer]);column.spacing=self.machine.windowsGuest?10:14;
        [footer.widthAnchor constraintEqualToAnchor:column.widthAnchor].active=YES;
        return column;
    }
    if([category isEqual:kVIMSettingsCategorySound]) {
        NSPopUpButton *output=[self audioPopup:NO],*input=[self audioPopup:YES];
        NSGridView *grid=[NSGridView gridViewWithViews:@[@[[NSTextField labelWithString:VIMLocalized(@"settings.sound-output", @"Sound Output:")],output],@[[NSTextField labelWithString:VIMLocalized(@"settings.microphone", @"Microphone:")],input]]];grid.rowSpacing=20;grid.columnSpacing=12;[grid columnAtIndex:0].xPlacement=NSGridCellPlacementTrailing;
        NSButton *hostAccess=[self button:VIMLocalized(@"vimmachinesettings.open-system-settings", @"Open System Settings") action:@selector(microphone:)];
        hostAccess.toolTip=VIMLocalized(@"settings.allow-virtual-intel-mac-to-use-this-mac-s-microphone", @"Allow ChimeraVM to use this Mac’s microphone.");
        return VIMColumn(@[grid,hostAccess,
            VIMText(VIMLocalized(@"settings.changes-take-effect-the-next-time-the-virtual-mac-starts", @"Changes take effect the next time the virtual machine starts."),NO)]);
    }
    if([category isEqual:kVIMSettingsCategoryNetwork]) {
        NSPopUpButton *source=[NSPopUpButton new];source.target=self;source.action=@selector(networkChanged:);
        [source addItemsWithTitles:@[VIMLocalized(@"settings.disconnected", @"Disconnected"),VIMLocalized(@"settings.shared-network-recommended", @"Shared Network (Recommended)"),VIMLocalized(@"settings.host-only-network", @"Host-Only Network"),VIMLocalized(@"settings.bridged-network", @"Bridged Network")]];
        NSArray *modes=@[@"shared",@"host",@"bridged"];NSString *mode=VIMNetworkMode(c);
        [source selectItemAtIndex:c[@"NetworkConnected"]&&![c[@"NetworkConnected"] boolValue]?0:1+[modes indexOfObject:mode]];
        [source.widthAnchor constraintEqualToConstant:270].active=YES;
        NSMutableArray *rows=[NSMutableArray arrayWithObject:@[[NSTextField labelWithString:VIMLocalized(@"settings.source", @"Source:")],source]];
        if([mode isEqual:@"bridged"]) {
            NSPopUpButton *bridge=[NSPopUpButton new];bridge.target=self;bridge.action=@selector(bridgeChanged:);
            [bridge addItemWithTitle:VIMLocalized(@"settings.automatic", @"Automatic")];bridge.lastItem.representedObject=@"";
            for(NSDictionary *interface in VIMNetworkBridgeInterfaces()){[bridge addItemWithTitle:interface[@"Name"]];bridge.lastItem.representedObject=interface[@"Identifier"];}
            for(NSMenuItem *item in bridge.itemArray)if([item.representedObject isEqual:c[@"BridgeInterface"]?:@""])[bridge selectItem:item];
            [rows addObject:@[[NSTextField labelWithString:VIMLocalized(@"settings.interface", @"Interface:")],bridge]];
        }
        [rows addObject:@[NSGridCell.emptyContentView,[self button:VIMLocalized(@"settings.advanced", @"Advanced…") action:@selector(networkAdvanced:)]]];
        NSGridView *grid=[NSGridView gridViewWithViews:rows];grid.columnSpacing=12;grid.rowSpacing=16;
        [grid columnAtIndex:0].xPlacement=NSGridCellPlacementTrailing;[grid columnAtIndex:1].xPlacement=NSGridCellPlacementLeading;
        NSString *explanation=[mode isEqual:@"host"]?VIMLocalized(@"settings.connects-to-this-mac-and-other-host-only-virtual-macs", @"Connects to this Mac and other host-only virtual machines, without access to the internet."):([mode isEqual:@"bridged"]?VIMLocalized(@"settings.connects-directly-to-your-local-network-other-devices-can-reach", @"Connects directly to your local network. Other devices can reach services you enable inside the virtual machine."):VIMLocalized(@"settings.the-virtual-mac-shares-this-mac-s-internet-connection", @"The virtual machine shares this Mac’s internet connection."));
        NSTextField *explanationLabel=VIMText(explanation,NO);
        BOOL supportsModernHTTPS=self.machine.windowsGuest&&VIMWindowsCapabilitiesForConfiguration(self.machine.guest,self.machine.configuration).requiresLegacyModernHTTPS;
        if(!supportsModernHTTPS) {
            NSStackView *column=VIMColumn(@[grid,explanationLabel]);
            [explanationLabel.widthAnchor constraintEqualToAnchor:column.widthAnchor].active=YES;
            return column;
        }
        NSDictionary<NSString *,id> *gtStatus=[VIMSession guestToolsStatusForMachine:self.machine]?:@{};
        BOOL vmRunning=[gtStatus[@"Running"] boolValue];
        BOOL agentConnected=[gtStatus[@"Connected"] boolValue];
        BOOL toolsInstalled=[gtStatus[@"Installed"] boolValue];
        BOOL tls12Enabled=[gtStatus[@"TLS12Enabled"] boolValue];
        BOOL tlsRebootRequired=[gtStatus[@"TLSRebootRequired"] boolValue];
        BOOL kb3140245Present=[gtStatus[@"KB3140245Present"] boolValue];
        BOOL kb4019276Present=[gtStatus[@"KB4019276Present"] boolValue];
        BOOL certsOutdated=[gtStatus[@"RootCertsOutdated"] boolValue];
        BOOL installerRunning=[gtStatus[@"InstallerRunning"] boolValue];
        NSString *guestOS=[gtStatus[@"GuestOSVersion"] isKindOfClass:NSString.class]?gtStatus[@"GuestOSVersion"]:@"";

        NSString *statusText=nil;
        NSString *iconName=@"info.circle";
        NSColor *iconColor=NSColor.secondaryLabelColor;
        NSString *actionTitle=nil;
        SEL actionSelector=@selector(applyModernHTTPSNow:);
        BOOL actionEnabled=NO;

        if(tlsRebootRequired) {
            statusText=VIMLocalized(@"settings.network.modern-https.status.reboot", @"Configured — restart Windows to activate");
            iconName=@"arrow.clockwise.circle.fill";
            iconColor=NSColor.systemOrangeColor;
            actionTitle=VIMLocalized(@"settings.network.modern-https.action.restart", @"Restart Windows");
            actionSelector=@selector(restartGuestForModernHTTPS:);
            actionEnabled=vmRunning;
        } else if(tls12Enabled) {
            if([guestOS hasPrefix:@"6.0"]&&!kb4019276Present) {
                statusText=VIMLocalized(@"settings.network.modern-https.status.vista-kb", @"Root CAs updated — Vista requires KB4019276 for TLS 1.2");
                iconName=@"exclamationmark.triangle.fill";
                iconColor=NSColor.systemOrangeColor;
                if(vmRunning&&agentConnected) {
                    actionTitle=VIMLocalized(@"settings.network.modern-https.action.update-certs", @"Update Root CAs");
                    actionSelector=@selector(applyModernHTTPSNow:);
                    actionEnabled=!installerRunning;
                } else if(!toolsInstalled) {
                    actionTitle=VIMLocalized(@"settings.guest-tools.action.install", @"Install Guest Tools…");
                    actionSelector=@selector(installGuestToolsAction:);
                    actionEnabled=vmRunning&&!installerRunning;
                } else {
                    actionTitle=VIMLocalized(@"settings.network.modern-https.action.update-certs", @"Update Root CAs");
                    actionSelector=@selector(applyModernHTTPSNow:);
                    actionEnabled=NO;
                }
            } else if([guestOS hasPrefix:@"6.1"]&&!kb3140245Present) {
                statusText=VIMLocalized(@"settings.network.modern-https.status.win7-kb", @"Enabled for apps — install KB3140245 for WinHTTP TLS 1.2");
                iconName=@"exclamationmark.triangle.fill";
                iconColor=NSColor.systemOrangeColor;
                actionTitle=VIMLocalized(@"settings.network.modern-https.action.update-certs", @"Update Root CAs");
                actionSelector=@selector(applyModernHTTPSNow:);
                actionEnabled=vmRunning&&agentConnected&&!installerRunning;
            } else if(certsOutdated) {
                statusText=VIMLocalized(@"settings.network.modern-https.status.outdated", @"Enabled — newer Root CAs available");
                iconName=@"exclamationmark.circle.fill";
                iconColor=NSColor.systemOrangeColor;
                actionTitle=VIMLocalized(@"settings.network.modern-https.action.update-certs", @"Update Root CAs");
                actionSelector=@selector(applyModernHTTPSNow:);
                actionEnabled=vmRunning&&!installerRunning;
            } else {
                statusText=VIMLocalized(@"settings.network.modern-https.status.enabled", @"Enabled (TLS 1.2 & Root CAs up to date)");
                iconName=@"checkmark.circle.fill";
                iconColor=NSColor.systemGreenColor;
                actionTitle=VIMLocalized(@"settings.network.modern-https.action.update-certs", @"Update Root CAs");
                actionSelector=@selector(applyModernHTTPSNow:);
                actionEnabled=vmRunning&&agentConnected&&!installerRunning;
            }
        } else {
            statusText=VIMLocalized(@"settings.network.modern-https.status.not-configured", @"Not configured");
            iconName=@"info.circle";
            iconColor=NSColor.secondaryLabelColor;
            actionTitle=VIMLocalized(@"settings.network.modern-https.action.enable", @"Enable Modern HTTPS…");
            actionSelector=@selector(applyModernHTTPSNow:);
            actionEnabled=vmRunning&&!installerRunning;
        }

        NSBox *divider=[NSBox new];divider.boxType=NSBoxSeparator;
        NSTextField *httpsTitle=VIMText(VIMLocalized(@"settings.network.modern-https-title", @"Modern HTTPS (TLS 1.2 & Root CA)"),YES);
        NSImageView *statusIcon=[NSImageView imageViewWithImage:[NSImage imageWithSystemSymbolName:iconName accessibilityDescription:nil]];
        statusIcon.symbolConfiguration=[NSImageSymbolConfiguration configurationWithPointSize:14 weight:NSFontWeightMedium];
        statusIcon.contentTintColor=iconColor;
        statusIcon.translatesAutoresizingMaskIntoConstraints=NO;
        [statusIcon.widthAnchor constraintEqualToConstant:16].active=YES;
        [statusIcon.heightAnchor constraintEqualToConstant:16].active=YES;
        NSTextField *statusLabel=VIMText(statusText,NO);
        statusLabel.textColor=NSColor.labelColor;
        statusLabel.font=[NSFont systemFontOfSize:12];
        [statusLabel setContentCompressionResistancePriority:NSLayoutPriorityDefaultLow forOrientation:NSLayoutConstraintOrientationHorizontal];
        NSStackView *statusRow=[NSStackView stackViewWithViews:@[statusIcon,statusLabel]];
        statusRow.orientation=NSUserInterfaceLayoutOrientationHorizontal;
        statusRow.alignment=NSLayoutAttributeTop;
        statusRow.spacing=6;
        NSButton *actionButton=[self button:actionTitle action:actionSelector];
        actionButton.enabled=actionEnabled;
        NSStackView *httpsSection=VIMColumn(@[httpsTitle,statusRow,actionButton]);
        httpsSection.spacing=8;
        NSStackView *column=VIMColumn(@[grid,explanationLabel,divider,httpsSection]);column.spacing=12;
        [explanationLabel.widthAnchor constraintEqualToAnchor:column.widthAnchor].active=YES;
        [divider.widthAnchor constraintEqualToAnchor:column.widthAnchor].active=YES;
        [httpsSection.widthAnchor constraintEqualToAnchor:column.widthAnchor].active=YES;
        [statusRow.widthAnchor constraintEqualToAnchor:httpsSection.widthAnchor].active=YES;
        return column;
    }
    if([category isEqual:kVIMSettingsCategoryInput]) {
        NSPopUpButton *release=[NSPopUpButton new];[release addItemsWithTitles:@[@"Control–Option",@"Command–Option"]];
        release.identifier=@"InputReleaseShortcut";release.target=self;release.action=@selector(inputPreferenceChanged:);
        [release selectItemAtIndex:[c[release.identifier] isEqual:@"command-option"]?1:0];
        NSPopUpButton *region=[NSPopUpButton new];[region addItemsWithTitles:@[VIMLocalized(@"vimmachinesettings.automatic-default", @"Automatic (Default)"),VIMLocalized(@"common.on", @"On"),VIMLocalized(@"common.off", @"Off")]];
        region.identifier=@"MouseRegionAccommodation";region.target=self;region.action=@selector(inputPreferenceChanged:);
        NSUInteger regionIndex=[@[@"automatic",@"on",@"off"] indexOfObject:c[region.identifier]?:@"automatic"];
        [region selectItemAtIndex:regionIndex==NSNotFound?0:regionIndex];
        NSButton *rawMouse=[self toggle:@"RelativeMouseRawInput" title:VIMLocalized(@"settings.input.relative-mouse-raw", @"Disable macOS pointer acceleration in Relative Mouse mode")];
        rawMouse.action=@selector(rawMouseChanged:);
        NSTextField *rawMouseNote=VIMText(VIMLocalized(@"settings.input.relative-mouse-raw-description", @"Provides 1:1 mouse movement for games. Trackpads keep macOS gestures."),NO);
        rawMouseNote.font=[NSFont systemFontOfSize:11];
        NSView *rawMouseBox=[NSView new];
        rawMouse.translatesAutoresizingMaskIntoConstraints=NO;
        rawMouseNote.translatesAutoresizingMaskIntoConstraints=NO;
        [rawMouseBox addSubview:rawMouse];
        [rawMouseBox addSubview:rawMouseNote];
        [NSLayoutConstraint activateConstraints:@[
            [rawMouse.topAnchor constraintEqualToAnchor:rawMouseBox.topAnchor],
            [rawMouse.leadingAnchor constraintEqualToAnchor:rawMouseBox.leadingAnchor],
            [rawMouse.trailingAnchor constraintLessThanOrEqualToAnchor:rawMouseBox.trailingAnchor],
            [rawMouseNote.topAnchor constraintEqualToAnchor:rawMouse.bottomAnchor constant:4],
            [rawMouseNote.leadingAnchor constraintEqualToAnchor:rawMouseBox.leadingAnchor constant:20],
            [rawMouseNote.trailingAnchor constraintEqualToAnchor:rawMouseBox.trailingAnchor],
            [rawMouseNote.bottomAnchor constraintEqualToAnchor:rawMouseBox.bottomAnchor]
        ]];
        NSBox *divider=[NSBox new];divider.boxType=NSBoxSeparator;
        if(self.machine.windowsGuest) {
            NSPopUpButton *mapping=[NSPopUpButton new];
            [mapping addItemsWithTitles:@[
                VIMLocalized(@"app.default", @"Default"),
                VIMLocalized(@"settings.keyboard-mapping.swap", @"Swap Command ↔ Control"),
                VIMLocalized(@"settings.keyboard-mapping.command-to-control", @"Command → Control")]];
            mapping.identifier=@"WindowsKeyboardMapping";
            mapping.accessibilityLabel=VIMLocalized(@"settings.keyboard-mapping.label", @"Command / Control Mapping");
            mapping.target=self;mapping.action=@selector(inputPreferenceChanged:);
            NSUInteger mappingIndex=[@[@"default",@"swap",@"command-to-control"] indexOfObject:c[@"WindowsKeyboardMapping"]?:@"default"];
            [mapping selectItemAtIndex:mappingIndex==NSNotFound?0:mappingIndex];
            CGFloat popupWidth=MAX(210,ceil(mapping.intrinsicContentSize.width));
            [mapping.widthAnchor constraintEqualToConstant:popupWidth].active=YES;
            [region.widthAnchor constraintEqualToConstant:popupWidth].active=YES;
            [release.widthAnchor constraintEqualToConstant:popupWidth].active=YES;
            NSGridView *grid=[NSGridView gridViewWithViews:@[
                @[[NSTextField labelWithString:VIMLocalized(@"vimmachinesettings.mouse-region-accommodation", @"Mouse Region Accommodation:")],region],
                @[[NSTextField labelWithString:VIMLocalized(@"settings.keyboard-mapping.title", @"Command / Control:")],mapping],
                @[[NSTextField labelWithString:VIMLocalized(@"vimmachinesettings.release-mouse-keyboard", @"Release Mouse & Keyboard:")],release]]];
            grid.columnSpacing=12;grid.rowSpacing=18;[grid columnAtIndex:0].xPlacement=NSGridCellPlacementTrailing;
            NSTextField *note=VIMText(VIMLocalized(@"settings.keyboard-mapping.description", @"Applies immediately. The Windows key is also available under Devices → Keyboard."),NO);
            NSStackView *column=VIMColumn(@[grid,divider,rawMouseBox,note]);column.spacing=12;
            [divider.widthAnchor constraintEqualToAnchor:column.widthAnchor].active=YES;
            [rawMouseBox.widthAnchor constraintEqualToAnchor:column.widthAnchor].active=YES;
            [note.widthAnchor constraintEqualToAnchor:column.widthAnchor].active=YES;
            return column;
        }
        for(NSPopUpButton *popup in @[region,release])[popup.widthAnchor constraintEqualToConstant:170].active=YES;
        NSGridView *grid=[NSGridView gridViewWithViews:@[
            @[[NSTextField labelWithString:VIMLocalized(@"vimmachinesettings.mouse-region-accommodation", @"Mouse Region Accommodation:")],region],
            @[[NSTextField labelWithString:VIMLocalized(@"vimmachinesettings.release-mouse-keyboard", @"Release Mouse & Keyboard:")],release]]];
        grid.columnSpacing=12;grid.rowSpacing=18;[grid columnAtIndex:0].xPlacement=NSGridCellPlacementTrailing;
        NSStackView *column=VIMColumn(@[grid,divider,rawMouseBox]);column.spacing=12;
        [divider.widthAnchor constraintEqualToAnchor:column.widthAnchor].active=YES;
        [rawMouseBox.widthAnchor constraintEqualToAnchor:column.widthAnchor].active=YES;
        return column;
    }
    if([category isEqual:kVIMSettingsCategoryOptical]) {
        NSArray *images=[VIMSession connectedImagesForMachine:self.machine];NSMutableArray *rows=[NSMutableArray new];
        NSUInteger driveNumber=0;
        for(NSDictionary *image in images) {
            NSUInteger slot=[image[@"Slot"] unsignedIntegerValue];NSString *path=image[@"Path"];
            NSPopUpButton *source=[NSPopUpButton new];
            source.target=self;source.action=@selector(opticalChanged:);source.tag=(NSInteger)slot;
            source.alignment=NSTextAlignmentLeft;
            [source addItemWithTitle:path.lastPathComponent];source.selectedItem.tag=0;
            NSImage *disc=[[NSImage alloc] initWithContentsOfFile:@"/System/Library/CoreServices/CoreTypes.bundle/Contents/Resources/CDAudioVolumeIcon.icns"]?:[NSImage imageWithSystemSymbolName:@"opticaldisc" accessibilityDescription:nil];
            disc.size=NSMakeSize(16,16);
            source.selectedItem.image=disc;
            [source.menu addItem:NSMenuItem.separatorItem];[source addItemWithTitle:VIMLocalized(@"ui.disconnect", @"Disconnect")];source.lastItem.tag=2;
            VIMSetOpticalImageTitle(source,disc,path.lastPathComponent);
            [source.widthAnchor constraintEqualToConstant:280].active=YES;
            [rows addObject:@[[NSTextField labelWithString:[NSString stringWithFormat:VIMLocalized(@"settings.drive-lu", @"Drive %lu:"),(unsigned long)++driveNumber]],source]];
        }
        if(!images.count) {
            NSPopUpButton *source=[NSPopUpButton new];source.target=self;source.action=@selector(opticalChanged:);source.tag=0;
            [source addItemWithTitle:VIMLocalized(@"settings.no-disc", @"No Disc")];[source.menu addItem:NSMenuItem.separatorItem];
            [source addItemWithTitle:VIMLocalized(@"settings.choose-image", @"Choose Image…")];source.lastItem.tag=1;
            [source.widthAnchor constraintEqualToConstant:280].active=YES;
            [rows addObject:@[[NSTextField labelWithString:VIMLocalized(@"settings.source", @"Source:")],source]];
        } else if(images.count<VIMImageSlotCount)[rows addObject:@[NSGridCell.emptyContentView,[self button:VIMLocalized(@"settings.connect-image", @"Connect Image…") action:@selector(chooseDisc:)]]];
        if(self.machine.windowsGuest) {
            NSButton *toolsBtn=[self button:VIMLocalized(@"session.install-vmware-tools", @"Install VMware Tools") action:@selector(installVMwareTools:)];
            if(!VIMIsXPWindowsGuest(self.machine.guest)) {
                NSButton *gpuBtn=[self button:VIMLocalized(@"session.install-virtio-gpu-drivers", @"Install VirtIO GPU Drivers") action:@selector(installVirtIOGPUDrivers:)];
                NSStackView *driverBtns=[NSStackView stackViewWithViews:@[toolsBtn,gpuBtn]];driverBtns.spacing=8;
                [rows addObject:@[NSGridCell.emptyContentView,driverBtns]];
            } else {
                [rows addObject:@[NSGridCell.emptyContentView,toolsBtn]];
            }
        }
        NSGridView *grid=[NSGridView gridViewWithViews:rows];grid.columnSpacing=12;grid.rowSpacing=14;[grid columnAtIndex:0].xPlacement=NSGridCellPlacementTrailing;
        NSTextField *note=VIMText(VIMLocalized(@"vimmachinesettings.connect-iso-cdr-toast-or-unencrypted-dmg-images", @"Connect ISO, CDR, Toast or unencrypted DMG images."),NO);
        if(!self.machine.windowsGuest) {
            NSStackView *column=VIMColumn(@[grid,note]);
            [note.widthAnchor constraintEqualToAnchor:column.widthAnchor].active=YES;
            return column;
        }
        NSDictionary<NSString *,id> *gtStatus=[VIMSession guestToolsStatusForMachine:self.machine]?:@{};
        BOOL vmRunning=[gtStatus[@"Running"] boolValue];
        BOOL agentConnected=[gtStatus[@"Connected"] boolValue];
        BOOL toolsInstalled=[gtStatus[@"Installed"] boolValue];
        BOOL updateAvailable=[gtStatus[@"UpdateAvailable"] boolValue];
        BOOL installerRunning=[gtStatus[@"InstallerRunning"] boolValue];
        NSString *driverVer=[gtStatus[@"DriverVersion"] isKindOfClass:NSString.class]?gtStatus[@"DriverVersion"]:@"";
        NSString *agentVer=[gtStatus[@"AgentVersion"] isKindOfClass:NSString.class]?gtStatus[@"AgentVersion"]:@"";
        NSString *driverDisplay=driverVer.length?driverVer:@"—";
        NSString *agentDisplay=agentVer.length?agentVer:@"—";

        NSString *toolsStatusText=nil;
        NSString *toolsIconName=@"info.circle";
        NSColor *toolsIconColor=NSColor.secondaryLabelColor;
        if(toolsInstalled&&updateAvailable) {
            toolsStatusText=[NSString stringWithFormat:VIMLocalized(@"settings.guest-tools.status.update", @"Update available · Driver %@ · Agent %@"),driverDisplay,agentDisplay];
            toolsIconName=@"arrow.up.circle.fill";
            toolsIconColor=NSColor.systemOrangeColor;
        } else if(agentConnected) {
            toolsStatusText=[NSString stringWithFormat:VIMLocalized(@"settings.guest-tools.status.connected", @"Connected · Driver %@ · Agent %@"),driverDisplay,agentDisplay];
            toolsIconName=@"checkmark.circle.fill";
            toolsIconColor=NSColor.systemGreenColor;
        } else if(toolsInstalled) {
            toolsStatusText=[NSString stringWithFormat:VIMLocalized(@"settings.guest-tools.status.installed", @"Installed · Driver %@ · Agent %@"),driverDisplay,agentDisplay];
            toolsIconName=@"checkmark.circle";
            toolsIconColor=NSColor.secondaryLabelColor;
        } else {
            toolsStatusText=VIMLocalized(@"settings.guest-tools.status.not-installed", @"Not installed");
        }

        NSBox *divider=[NSBox new];divider.boxType=NSBoxSeparator;
        NSTextField *toolsTitle=VIMText(VIMLocalized(@"settings.guest-tools.title", @"Guest Tools"),YES);
        NSImageView *toolsIcon=[NSImageView imageViewWithImage:[NSImage imageWithSystemSymbolName:toolsIconName accessibilityDescription:nil]];
        toolsIcon.symbolConfiguration=[NSImageSymbolConfiguration configurationWithPointSize:14 weight:NSFontWeightMedium];
        toolsIcon.contentTintColor=toolsIconColor;
        toolsIcon.translatesAutoresizingMaskIntoConstraints=NO;
        [toolsIcon.widthAnchor constraintEqualToConstant:16].active=YES;
        [toolsIcon.heightAnchor constraintEqualToConstant:16].active=YES;
        NSTextField *toolsStatusLabel=VIMText(toolsStatusText,NO);
        toolsStatusLabel.textColor=NSColor.labelColor;
        toolsStatusLabel.font=[NSFont systemFontOfSize:12];
        [toolsStatusLabel setContentCompressionResistancePriority:NSLayoutPriorityDefaultLow forOrientation:NSLayoutConstraintOrientationHorizontal];
        NSStackView *toolsStatusRow=[NSStackView stackViewWithViews:@[toolsIcon,toolsStatusLabel]];
        toolsStatusRow.orientation=NSUserInterfaceLayoutOrientationHorizontal;
        toolsStatusRow.alignment=NSLayoutAttributeTop;
        toolsStatusRow.spacing=6;
        NSString *toolsButtonTitle=(toolsInstalled&&updateAvailable)?
            VIMLocalized(@"settings.guest-tools.action.update", @"Update Guest Tools…"):
            VIMLocalized(@"settings.guest-tools.action.install", @"Install Guest Tools…");
        NSButton *toolsButton=[self button:toolsButtonTitle action:@selector(installGuestToolsAction:)];
        toolsButton.enabled=vmRunning&&!installerRunning;
        NSStackView *toolsSection=VIMColumn(@[toolsTitle,toolsStatusRow,toolsButton]);
        toolsSection.spacing=8;
        NSStackView *column=VIMColumn(@[grid,note,divider,toolsSection]);column.spacing=12;
        [note.widthAnchor constraintEqualToAnchor:column.widthAnchor].active=YES;
        [divider.widthAnchor constraintEqualToAnchor:column.widthAnchor].active=YES;
        [toolsSection.widthAnchor constraintEqualToAnchor:column.widthAnchor].active=YES;
        [toolsStatusRow.widthAnchor constraintEqualToAnchor:toolsSection.widthAnchor].active=YES;
        return column;
    }
    if([category isEqual:kVIMSettingsCategoryBattery]) {
        NSButton *passPower=[self toggle:@"PassPowerStatus" title:VIMLocalized(@"settings.battery.pass-power-status", @"Pass power status to VM")];
        NSTextField *description=VIMText(VIMLocalized(@"settings.battery.description", @"Exposes a virtual ACPI battery and AC adapter mirroring your Mac’s power status. Changes take effect the next time this virtual machine starts."),NO);
        NSStackView *column=VIMColumn(@[passPower,description]);
        [description.widthAnchor constraintEqualToAnchor:column.widthAnchor].active=YES;
        return column;
    }
    if([category isEqual:kVIMSettingsCategorySecurity]) {
        NSString *firmware=VIMWindowsFirmwareMode(c,self.machine.guest);
        BOOL isUEFI=[firmware isEqual:@"uefi64"];
        VIMWindowsCapabilities winCaps=VIMWindowsCapabilitiesForConfiguration(self.machine.guest,c);
        BOOL tpmEffective=VIMWindowsTPMEnabled(self.machine.guest,c);
        BOOL tpmInitialized=self.machine.hasInitializedTPMState;
        BOOL running=[VIMSession isRunningMachine:self.machine];
        BOOL busy=running||[VIMDiskMaintenance isMaintainingPackage:self.machine.URL]||[VIMSnapshotManager isBusyForPackage:self.machine.URL]||[VIMLibraryViewController isMovingPackageURL:self.machine.URL];

        NSTextField *firmwareValue=[NSTextField labelWithString:![firmware isEqual:@"bios"]
            ?VIMLocalized(@"settings.security.firmware.uefi", @"UEFI")
            :VIMLocalized(@"settings.security.firmware.bios", @"BIOS")];
        firmwareValue.font=[NSFont systemFontOfSize:13];
        firmwareValue.textColor=NSColor.labelColor;

        NSButton *tpmCheck=[NSButton checkboxWithTitle:VIMLocalized(@"settings.security.enable-tpm", @"Enable virtual TPM 2.0") target:self action:@selector(windowsTPMChanged:)];
        tpmCheck.identifier=@"TPMEnabled";
        tpmCheck.state=tpmEffective?NSControlStateValueOn:NSControlStateValueOff;
        BOOL tpmToggleable=(isUEFI&&winCaps.supportsTPM2&&!busy);
        tpmCheck.enabled=tpmToggleable;
        self.fields[@"TPMEnabled"]=tpmCheck;

        NSString *tpmHintCopy=nil;
        if(!isUEFI||!winCaps.supportsTPM2) {
            tpmHintCopy=VIMLocalized(@"settings.security.tpm-requires-uefi", @"Requires 64-bit UEFI firmware.");
        } else if(winCaps.requiresTPM2) {
            tpmHintCopy=VIMLocalized(@"settings.security.tpm-required-win11", @"Required by Windows 11.");
        } else if(running) {
            tpmHintCopy=VIMLocalized(@"settings.security.tpm-stop-to-change", @"Shut down to change or reset TPM.");
        } else {
            tpmHintCopy=VIMLocalized(@"settings.security.tpm-bundle-note", @"Applies on next start.");
        }
        NSTextField *tpmHint=VIMText(tpmHintCopy,NO);
        tpmHint.font=[NSFont systemFontOfSize:11];
        [tpmHint.widthAnchor constraintEqualToConstant:275].active=YES;

        NSMutableArray<NSView *> *tpmControls=[NSMutableArray arrayWithObjects:tpmCheck,tpmHint,nil];
        if(tpmEffective||tpmInitialized) {
            NSString *tpmStatusText=tpmInitialized
                ?VIMLocalized(@"settings.security.tpm-status.initialized", @"Initialized")
                :VIMLocalized(@"settings.security.tpm-status.not-initialized", @"Initializes on next start");
            NSImageView *tpmStatusIcon=[NSImageView imageViewWithImage:[NSImage imageWithSystemSymbolName:tpmInitialized?@"checkmark.circle.fill":@"info.circle" accessibilityDescription:nil]];
            tpmStatusIcon.symbolConfiguration=[NSImageSymbolConfiguration configurationWithPointSize:13 weight:NSFontWeightMedium];
            tpmStatusIcon.contentTintColor=tpmInitialized?NSColor.systemGreenColor:NSColor.secondaryLabelColor;
            tpmStatusIcon.translatesAutoresizingMaskIntoConstraints=NO;
            [tpmStatusIcon.widthAnchor constraintEqualToConstant:15].active=YES;
            [tpmStatusIcon.heightAnchor constraintEqualToConstant:15].active=YES;
            NSTextField *tpmStatusLabel=VIMText(tpmStatusText,NO);
            tpmStatusLabel.font=[NSFont systemFontOfSize:12];
            tpmStatusLabel.textColor=NSColor.labelColor;
            NSStackView *tpmStatusRow=[NSStackView stackViewWithViews:@[tpmStatusIcon,tpmStatusLabel]];
            tpmStatusRow.orientation=NSUserInterfaceLayoutOrientationHorizontal;
            tpmStatusRow.alignment=NSLayoutAttributeCenterY;
            tpmStatusRow.spacing=6;

            NSButton *resetTPM=[self button:VIMLocalized(@"settings.security.reset-tpm.button", @"Reset TPM…") action:@selector(resetTPMStateAction:)];
            resetTPM.enabled=!busy&&tpmInitialized;
            if(running)resetTPM.toolTip=VIMLocalized(@"settings.security.reset-tpm.tooltip-running", @"Shut down this virtual machine before resetting the virtual TPM.");
            else if(!tpmInitialized)resetTPM.toolTip=VIMLocalized(@"settings.security.reset-tpm.tooltip-empty", @"No TPM data stored yet.");
            else resetTPM.toolTip=VIMLocalized(@"settings.security.reset-tpm.tooltip", @"Erase stored TPM keys and data.");

            [tpmControls addObject:tpmStatusRow];
            [tpmControls addObject:resetTPM];
        }
        NSStackView *tpmColumn=VIMColumn(tpmControls);
        tpmColumn.spacing=6;

        NSButton *sbToggle=[self toggle:@"SecureBootEnabled" title:VIMLocalized(@"settings.security.secure-boot", @"Enable UEFI Secure Boot (OVMF)")];
        sbToggle.enabled=![firmware isEqual:@"bios"]&&!busy;
        NSPopUpButton *dsePopup=[NSPopUpButton new];
        NSArray *dseValues=@[@"off",@"whitelist",@"permissive"];
        NSArray *dseTitles=@[
            VIMLocalized(@"settings.security.dse-off", @"Off (Strict Windows DSE)"),
            VIMLocalized(@"settings.security.dse-whitelist", @"Whitelist (Recommended)"),
            VIMLocalized(@"settings.security.dse-permissive", @"Permissive (Allow All Local Drivers)")];
        [dsePopup addItemsWithTitles:dseTitles];
        NSString *curDSE=VIMEffectiveDriverSignatureCompat(self.renderValues?:self.machine.editableConfiguration,@{});
        NSUInteger dseIdx=[dseValues indexOfObject:curDSE];
        [dsePopup selectItemAtIndex:dseIdx!=NSNotFound?dseIdx:1];
        dsePopup.enabled=!busy;
        dsePopup.target=self;dsePopup.action=@selector(dseCompatChanged:);
        [dsePopup.widthAnchor constraintEqualToConstant:250].active=YES;
        NSGridView *grid=[NSGridView gridViewWithViews:@[
            @[[NSTextField labelWithString:VIMLocalized(@"settings.security.firmware-label", @"Firmware:")],firmwareValue],
            @[[NSTextField labelWithString:VIMLocalized(@"settings.security.tpm-label", @"TPM 2.0:")],tpmColumn],
            @[NSGridCell.emptyContentView,sbToggle],
            @[[NSTextField labelWithString:VIMLocalized(@"settings.security.dse-label", @"Driver Signature Compat:")],dsePopup],
        ]];
        grid.columnSpacing=12;grid.rowSpacing=14;
        [grid columnAtIndex:0].xPlacement=NSGridCellPlacementTrailing;
        [grid columnAtIndex:1].xPlacement=NSGridCellPlacementLeading;

        return VIMColumn(@[grid]);
    }
    NSString *file=[self.machine.configuration[@"Disk"] lastPathComponent]?:@"System.qcow2";
    NSPopUpButton *source=[NSPopUpButton new];[source addItemWithTitle:file];source.toolTip=file;
    [source.widthAnchor constraintEqualToConstant:250].active=YES;
    uint64_t capacity=self.machine.diskCapacityBytes;NSNumber *allocated=nil;
    BOOL external=[c[@"DiskExternal"] boolValue];
    BOOL managedQCOW=!external&&![c[@"DiskFormat"] isEqual:@"raw"];
    NSURL *diskURL=external?[NSURL fileURLWithPath:c[@"Disk"]]:[self.machine.URL URLByAppendingPathComponent:c[@"Disk"]];
    [diskURL getResourceValue:&allocated forKey:NSURLTotalFileAllocatedSizeKey error:nil];
    NSString *size=allocated?[NSByteCountFormatter stringFromByteCount:allocated.longLongValue countStyle:NSByteCountFormatterCountStyleFile]:VIMLocalized(@"library.unavailable", @"Unavailable");
    BOOL running=[VIMSession isRunningMachine:self.machine];
    BOOL busy=[VIMDiskMaintenance hasActiveOperation]||[VIMSnapshotManager isBusyForPackage:self.machine.URL]||[VIMLibraryViewController isMovingPackageURL:self.machine.URL];
    BOOL hasSnapshots=[VIMSnapshotManager snapshotsForMachineURL:self.machine.URL currentIdentifier:nil].count>0;
    NSUInteger currentGiB=capacity?(NSUInteger)MAX(1ULL,(capacity+(1ULL<<30)-1)/(1ULL<<30)):0;

    NSButton *reveal=[self button:VIMLocalized(@"app.show-in-finder", @"Show in Finder") action:@selector(reveal:)];
    NSButton *move=[self button:VIMLocalized(@"library.move", @"Move…") action:@selector(moveMachine:)];
    move.enabled=!running&&!busy;
    NSStackView *locationTools=[NSStackView stackViewWithViews:@[reveal,move]];locationTools.spacing=8;

    NSTextField *capacityLabel=[NSTextField labelWithString:capacity?[NSString stringWithFormat:@"%g GB",capacity/(double)(1ULL<<30)]:VIMLocalized(@"settings.not-recorded", @"Not recorded")];
    NSButton *resize=[self button:VIMLocalized(@"settings.disk.resize-button", @"Resize Disk…") action:@selector(resizeDisk:)];
    resize.enabled=managedQCOW&&!running&&!busy&&!hasSnapshots&&capacity>0&&currentGiB<2048;
    if(running)resize.toolTip=VIMLocalized(@"vimmachine.stop-before-resizing", @"Shut down this virtual machine before resizing its disk.");
    else if(hasSnapshots)resize.toolTip=VIMLocalized(@"vimmachine.resize-has-snapshots", @"Delete all snapshots before resizing this virtual disk.");
    else if(currentGiB>=2048)resize.toolTip=VIMLocalized(@"settings.disk.resize-tooltip-max", @"This virtual disk is already at the maximum supported capacity (2048 GB).");
    else resize.toolTip=VIMLocalized(@"settings.disk.resize-tooltip", @"Enlarge this virtual machine’s virtual disk capacity.");
    NSStackView *capacityRow=[NSStackView stackViewWithViews:@[capacityLabel,resize]];capacityRow.spacing=12;capacityRow.alignment=NSLayoutAttributeFirstBaseline;

    NSButton *reclaim=[self button:VIMLocalized(@"diskmaintenance.reclaim-space", @"Reclaim Space…") action:@selector(maintainDisk:)],*compress=[self button:VIMLocalized(@"diskmaintenance.compress", @"Compress…") action:@selector(maintainDisk:)];compress.tag=1;
    reclaim.enabled=compress.enabled=managedQCOW&&!running&&!busy&&!hasSnapshots;
    reclaim.toolTip=VIMLocalized(@"diskmaintenance.rebuild-the-disk-image-to-recover-unused-storage", @"Rebuild the disk image to recover unused storage.");
    compress.toolTip=VIMLocalized(@"diskmaintenance.reclaim-unused-storage-and-compress-existing-data", @"Reclaim unused storage and compress existing data.");
    NSStackView *tools=[NSStackView stackViewWithViews:@[reclaim,compress]];tools.spacing=8;

    NSMutableArray *rows=[@[
        @[[NSTextField labelWithString:VIMLocalized(@"settings.source", @"Source:")],source],
        @[NSGridCell.emptyContentView,locationTools],
        @[[NSTextField labelWithString:VIMLocalized(@"diskmaintenance.capacity", @"Capacity:")],capacityRow],
        @[[NSTextField labelWithString:VIMLocalized(@"diskmaintenance.space-on-this-mac", @"Space on this Mac:")],[NSTextField labelWithString:size]],
        @[[NSTextField labelWithString:VIMLocalized(@"diskmaintenance.maintenance", @"Maintenance:")],tools]
    ] mutableCopy];
    BOOL isXP=VIMIsXPWindowsGuest(self.machine.guest);
    if(self.machine.windowsGuest) {
        NSString *fwMode=VIMWindowsFirmwareMode(c,self.machine.guest);
        BOOL uefiWin=![fwMode isEqual:@"bios"];
        NSPopUpButton *firmware=[NSPopUpButton new];
        [firmware addItemsWithTitles:VIMWindowsFirmwareLabels()];
        [firmware selectItemAtIndex:[VIMWindowsFirmwareModes() indexOfObject:fwMode]];
        firmware.enabled=!running&&!busy;
        firmware.target=self;firmware.action=@selector(windowsFirmwareChanged:);
        firmware.toolTip=VIMLocalized(@"windows.firmware.tip",@"Changes boot firmware only. The existing disk and partition table are preserved.");
        [firmware.widthAnchor constraintEqualToConstant:250].active=YES;
        [rows addObject:@[[NSTextField labelWithString:VIMLocalized(@"windows.firmware.label",@"Firmware")],firmware]];

        NSPopUpButton *bus=[NSPopUpButton new];
        if(!uefiWin){[bus addItemWithTitle:@"PIIX3 IDE (Compatible)"];bus.lastItem.representedObject=@"ide";}
        [bus addItemWithTitle:@"SATA AHCI (ICH9)"];bus.lastItem.representedObject=@"ahci";
        if(uefiWin){[bus addItemWithTitle:@"NVMe (Win10/11)"];bus.lastItem.representedObject=@"nvme";}
        [bus addItemWithTitle:@"VirtIO Block"];bus.lastItem.representedObject=@"virtio";
        if([c[@"StorageBus"] isEqual:@"virtio-scsi"]) {
            [bus addItemWithTitle:@"VirtIO SCSI"];bus.lastItem.representedObject=@"virtio-scsi";
        }
        NSString *rawBus=c[@"DiskBus"]?:c[@"StorageBus"]?:(isXP?@"ide":@"ahci");
        NSString *curBus=[rawBus isEqual:@"virtio-blk"]?@"virtio":((!uefiWin&&[rawBus isEqual:@"nvme"])?@"ahci":rawBus);
        NSInteger busIdx=0;
        for(NSInteger i=0;i<bus.numberOfItems;i++)
            if([[bus itemAtIndex:i].representedObject isEqual:curBus]){busIdx=i;break;}
        [bus selectItemAtIndex:busIdx];
        bus.target=self;bus.action=@selector(diskBusChanged:);
        bus.enabled=!running&&!busy;
        [bus.widthAnchor constraintEqualToConstant:250].active=YES;
        [rows addObject:@[[NSTextField labelWithString:@"Controller:"],bus]];
    }
    if(VIMSnapshotsEnabled()&&managedQCOW) {
        NSButton *manageSnapshots=[self button:VIMLocalized(@"settings.disk.manage-snapshots", @"Manage Snapshots…") action:@selector(manageSnapshots:)];
        [rows addObject:@[[NSTextField labelWithString:VIMLocalized(@"settings.disk.snapshots-label", @"Snapshots:")],manageSnapshots]];
    }
    NSGridView *grid=[NSGridView gridViewWithViews:rows];
    grid.columnSpacing=12;grid.rowSpacing=14;
    [grid columnAtIndex:0].xPlacement=NSGridCellPlacementTrailing;[grid columnAtIndex:1].xPlacement=NSGridCellPlacementLeading;
    if(isXP)return VIMColumn(@[grid,VIMText(@"IDE is compatible with all retail XP discs. Use AHCI (ICH9) only when ICH7–ICH10 AHCI drivers are installed in XP (e.g. Integral Edition). Changes apply on next start.",NO)]);
    return VIMColumn(@[grid]);
}
- (void)maintainDisk:(NSButton *)sender {
    if(self.maintenanceWindow||[VIMDiskMaintenance hasActiveOperation])return;
    if([VIMSession isRunningMachine:self.machine]){self.feedback.stringValue=VIMLocalized(@"diskmaintenance.shut-down-this-mac-before-maintaining-its-disk", @"Shut down this virtual machine before maintaining its disk.");return;}
    BOOL compressed=sender.tag==1;
    NSAlert *alert=[NSAlert new];alert.messageText=compressed?VIMLocalized(@"diskmaintenance.compress-this-mac-s-disk", @"Compress this virtual machine’s disk?"):VIMLocalized(@"diskmaintenance.reclaim-space-from-this-mac-s-disk", @"Reclaim space from this virtual machine’s disk?");
    alert.informativeText=[NSString stringWithFormat:compressed?
        VIMLocalized(@"diskmaintenance.reclaim-unused-image-storage-and-compress-existing-data-for-new-writes-stay", @"Reclaim unused image storage and compress existing data for “%@”. New writes stay uncompressed.\n\nThis needs temporary free space. Wait for the operation to finish and keep the drive connected."):
        VIMLocalized(@"diskmaintenance.recover-unused-image-storage-for-deleted-files-may-still-occupy-space-inside", @"Recover unused image storage for “%@”. Deleted files may still occupy space inside the image.\n\nThis needs temporary free space. Wait for the operation to finish and keep the drive connected."),self.machine.name];
    [alert addButtonWithTitle:compressed?VIMLocalized(@"diskmaintenance.compress-2", @"Compress"):VIMLocalized(@"diskmaintenance.reclaim-space-2", @"Reclaim Space")];[alert addButtonWithTitle:VIMLocalized(@"common.cancel", @"Cancel")];
    VIMPresentAlert(alert,self.window,^(NSModalResponse response){
        if(response==NSAlertFirstButtonReturn)[self runDiskMaintenance:compressed];
    });
}
- (void)runDiskMaintenance:(BOOL)compressed {
    if(self.maintenanceWindow||[VIMDiskMaintenance hasActiveOperation])return;
    NSString *qemuImgPath=[VIMMachine resolvedQemuImgPath];
    if(!qemuImgPath.length) {
        VIMPresentError([NSError errorWithDomain:@"VirtualIntelMac.Runtime" code:1 userInfo:@{NSLocalizedDescriptionKey:VIMLocalized(@"vimmachinesettings.open-the-complete-virtual-intel-mac-app-to-maintain", @"Open the complete ChimeraVM app to maintain its disks.")}],self.window);
        return;
    }
    NSURL *image=[NSURL fileURLWithPath:qemuImgPath];
    NSWindow *window=[[NSWindow alloc] initWithContentRect:NSMakeRect(0,0,440,208) styleMask:NSWindowStyleMaskTitled backing:NSBackingStoreBuffered defer:NO];
    window.title=self.machine.name;window.releasedWhenClosed=NO;
    window.tabbingMode=NSWindowTabbingModeDisallowed;
    NSTextField *title=VIMText(compressed?VIMLocalized(@"diskmaintenance.compressing-disk-2", @"Compressing Disk"):VIMLocalized(@"diskmaintenance.reclaiming-disk-space-2", @"Reclaiming Disk Space"),YES);title.font=[NSFont systemFontOfSize:15 weight:NSFontWeightSemibold];
    NSTextField *machine=VIMText(self.machine.name,NO);machine.lineBreakMode=NSLineBreakByTruncatingMiddle;machine.maximumNumberOfLines=1;machine.toolTip=self.machine.name;
    NSStackView *identity=VIMColumn(@[title,machine]);identity.spacing=4;
    NSStackView *header=[NSStackView stackViewWithViews:@[VIMDiskSymbol(28),identity]];header.spacing=14;header.alignment=NSLayoutAttributeCenterY;
    NSTextField *status=VIMText(VIMLocalized(@"diskmaintenance.checking-disk", @"Checking disk…"),NO);status.textColor=NSColor.labelColor;
    NSTextField *percentage=[NSTextField labelWithString:@""];percentage.font=[NSFont monospacedDigitSystemFontOfSize:12 weight:NSFontWeightRegular];
    percentage.textColor=NSColor.secondaryLabelColor;percentage.alignment=NSTextAlignmentRight;
    [percentage.widthAnchor constraintEqualToConstant:44].active=YES;
    NSStackView *statusRow=[NSStackView stackViewWithViews:@[status,percentage]];statusRow.spacing=12;statusRow.alignment=NSLayoutAttributeFirstBaseline;
    [status.widthAnchor constraintEqualToAnchor:statusRow.widthAnchor constant:-56].active=YES;
    NSTextField *explanation=VIMText(VIMLocalized(@"vimmachinesettings.the-original-disk-is-kept-until-the-operation-finishes", @"The original disk is kept until the operation finishes."),NO);explanation.font=[NSFont systemFontOfSize:11];
    NSProgressIndicator *progress=[NSProgressIndicator new];progress.style=NSProgressIndicatorStyleBar;progress.indeterminate=YES;
    progress.minValue=0;progress.maxValue=1;[progress startAnimation:nil];
    NSStackView *activity=VIMColumn(@[statusRow,progress]);activity.spacing=8;
    NSStackView *content=VIMColumn(@[header,activity,explanation]);content.spacing=20;content.translatesAutoresizingMaskIntoConstraints=NO;
    [window.contentView addSubview:content];
    [NSLayoutConstraint activateConstraints:@[[content.leadingAnchor constraintEqualToAnchor:window.contentView.leadingAnchor constant:24],
        [content.trailingAnchor constraintEqualToAnchor:window.contentView.trailingAnchor constant:-24],
        [content.topAnchor constraintEqualToAnchor:window.contentView.topAnchor constant:24],
        [content.bottomAnchor constraintEqualToAnchor:window.contentView.bottomAnchor constant:-24],
        [header.widthAnchor constraintEqualToAnchor:content.widthAnchor],
        [identity.widthAnchor constraintEqualToAnchor:header.widthAnchor constant:-50],
        [activity.widthAnchor constraintEqualToAnchor:content.widthAnchor],
        [statusRow.widthAnchor constraintEqualToAnchor:activity.widthAnchor],
        [progress.widthAnchor constraintEqualToAnchor:activity.widthAnchor],
        [explanation.widthAnchor constraintEqualToAnchor:content.widthAnchor]]];
    self.maintenanceWindow=window;
    NSError *error=nil;
    BOOL started=[VIMDiskMaintenance startForPackage:self.machine.URL identifier:self.machine.configuration[@"Identifier"] qemuImage:image compressed:compressed
        progress:^(NSString *phase,double fraction){
            status.stringValue=phase;percentage.stringValue=fraction<0?@"":[NSString stringWithFormat:@"%.0f%%",floor(fraction*100)];
            progress.accessibilityLabel=phase;
            progress.indeterminate=fraction<0;
            if(fraction<0)[progress startAnimation:nil];else {[progress stopAnimation:nil];progress.doubleValue=fraction;}
        } completion:^(NSDictionary *value,NSError *issue){
            [self.window endSheet:window];[window orderOut:nil];
            self.maintenanceWindow=nil;self.diskActivity=nil;
            [self diskMaintenanceFinished:value error:issue compressed:compressed];
        } error:&error];
    if(!started){self.maintenanceWindow=nil;VIMPresentError(error,self.window);return;}
    self.diskActivity=[VIMInstallationActivity beginWithReason:compressed?VIMLocalized(@"diskmaintenance.compressing-a-virtual-mac-disk", @"Compressing a virtual machine disk"):VIMLocalized(@"diskmaintenance.reclaiming-virtual-mac-disk-space", @"Reclaiming virtual machine disk space")];
    [self.window beginSheet:window completionHandler:nil];
}
- (void)diskMaintenanceFinished:(NSDictionary *)result error:(NSError *)failure compressed:(BOOL)compressed {
    [self readStorageSizes];[self render];
    [NSNotificationCenter.defaultCenter postNotificationName:@"VIMLibraryChanged" object:nil];
    if(self.completion)self.completion();
    if(failure){VIMPresentError(failure,self.window);return;}
    NSAlert *finished=[NSAlert new];finished.messageText=[result[@"Changed"] boolValue]?(compressed?VIMLocalized(@"diskmaintenance.disk-compressed", @"Disk compressed"):VIMLocalized(@"diskmaintenance.space-reclaimed", @"Space reclaimed")):VIMLocalized(@"diskmaintenance.no-additional-space-to-reclaim", @"No additional space to reclaim");
    if([result[@"Changed"] boolValue]) {
        NSString *(^size)(NSNumber *)=^NSString *(NSNumber *bytes){return [NSByteCountFormatter stringFromByteCount:bytes.longLongValue countStyle:NSByteCountFormatterCountStyleFile];};
        NSNumber *saved=@([result[@"BeforeBytes"] unsignedLongLongValue]-[result[@"AfterBytes"] unsignedLongLongValue]);
        finished.informativeText=[NSString stringWithFormat:VIMLocalized(@"diskmaintenance.saved-for-the-virtual-disk-s-capacity-is-unchanged", @"Saved %@ for “%@”. The virtual disk’s capacity is unchanged."),size(saved),self.machine.name];
        NSGridView *summary=[NSGridView gridViewWithViews:@[@[VIMText(VIMLocalized(@"diskmaintenance.before", @"Before"),NO),VIMText(size(result[@"BeforeBytes"]),NO)],
            @[VIMText(VIMLocalized(@"diskmaintenance.after", @"After"),NO),VIMText(size(result[@"AfterBytes"]),YES)]]];summary.columnSpacing=24;summary.rowSpacing=8;
        [summary columnAtIndex:1].xPlacement=NSGridCellPlacementTrailing;
        [summary layoutSubtreeIfNeeded];
        NSSize summarySize=summary.fittingSize;
        summary.frame=NSMakeRect(0,0,MAX(220,ceil(summarySize.width)),ceil(summarySize.height));
        finished.accessoryView=summary;
    } else finished.informativeText=[NSString stringWithFormat:VIMLocalized(@"diskmaintenance.already-uses-the-same-or-less-storage-its-original-disk-was-kept", @"“%@” already uses the same or less storage. Its original disk was kept."),self.machine.name];
    [finished addButtonWithTitle:VIMLocalized(@"common.ok", @"OK")];VIMPresentAlert(finished,self.window,nil);
}
- (void)manageSnapshots:(id)sender {
    (void)sender;
    [VIMSnapshotWindow showForMachine:self.machine];
}
- (void)moveMachine:(id)sender {
    (void)sender;
    [self saveDescription];
    [self.window makeFirstResponder:nil];
    if(self.invalidField)return;
    __weak typeof(self) weakSelf=self;
    [VIMLibraryViewController moveMachine:self.machine fromWindow:self.window completion:^(BOOL moved, NSError *error){
        (void)error;
        if(!moved||!weakSelf)return;
        VIMMachine *fresh=[VIMMachine loadURL:weakSelf.machine.URL error:nil];
        if(fresh)weakSelf.machine=fresh;
        weakSelf.window.title=[NSString stringWithFormat:VIMLocalized(@"ui.configuration", @"“%@” Configuration"),weakSelf.machine.name];
        [weakSelf readStorageSizes];
        [weakSelf render];
        if(weakSelf.completion)weakSelf.completion();
    }];
}
- (void)resizeStepperChanged:(NSStepper *)sender {
    NSTextField *field=(id)sender.cell.representedObject;
    if([field isKindOfClass:NSTextField.class])field.integerValue=sender.integerValue;
}
- (void)resizeDisk:(id)sender {
    (void)sender;
    if(self.maintenanceWindow||[VIMDiskMaintenance hasActiveOperation]||[VIMSnapshotManager isBusyForPackage:self.machine.URL]||[VIMLibraryViewController isMovingPackageURL:self.machine.URL])return;
    if([VIMSession isRunningMachine:self.machine]) {
        self.feedback.stringValue=VIMLocalized(@"vimmachine.stop-before-resizing", @"Shut down this virtual machine before resizing its disk.");
        return;
    }
    if([VIMSnapshotManager snapshotsForMachineURL:self.machine.URL currentIdentifier:nil].count>0) {
        self.feedback.stringValue=VIMLocalized(@"vimmachine.resize-has-snapshots", @"Delete all snapshots before resizing this virtual disk.");
        return;
    }
    uint64_t capacity=self.machine.diskCapacityBytes;
    if(!capacity)return;
    NSUInteger currentGiB=(NSUInteger)MAX(1ULL,(capacity+(1ULL<<30)-1)/(1ULL<<30));
    if(currentGiB>=2048) {
        self.feedback.stringValue=VIMLocalized(@"settings.disk.resize-tooltip-max", @"This virtual disk is already at the maximum supported capacity (2048 GB).");
        return;
    }
    NSUInteger suggestedGiB=MIN((NSUInteger)2048,currentGiB+16);
    NSTextField *currentField=[NSTextField labelWithString:[NSString stringWithFormat:@"%lu GB",(unsigned long)currentGiB]];
    NSTextField *sizeField=[NSTextField textFieldWithString:[NSString stringWithFormat:@"%lu",(unsigned long)suggestedGiB]];
    [sizeField.widthAnchor constraintEqualToConstant:90].active=YES;
    NSStepper *stepper=[NSStepper new];
    stepper.minValue=(double)(currentGiB+1);stepper.maxValue=2048;stepper.increment=8;
    stepper.doubleValue=(double)suggestedGiB;
    stepper.target=self;stepper.action=@selector(resizeStepperChanged:);
    stepper.cell.representedObject=sizeField;
    NSStackView *sizeRow=[NSStackView stackViewWithViews:@[sizeField,[NSTextField labelWithString:@"GB"],stepper]];
    sizeRow.spacing=6;sizeRow.alignment=NSLayoutAttributeFirstBaseline;
    NSGridView *grid=[NSGridView gridViewWithViews:@[
        @[[NSTextField labelWithString:VIMLocalized(@"settings.disk.resize-current-label", @"Current Capacity:")],currentField],
        @[[NSTextField labelWithString:VIMLocalized(@"settings.disk.resize-new-label", @"New Capacity:")],sizeRow]
    ]];
    grid.columnSpacing=12;grid.rowSpacing=14;grid.rowAlignment=NSGridRowAlignmentFirstBaseline;
    [grid columnAtIndex:0].xPlacement=NSGridCellPlacementTrailing;
    [grid columnAtIndex:1].xPlacement=NSGridCellPlacementLeading;
    VIMAlignFormBaselines(grid);
    NSTextField *note=VIMText(self.machine.windowsGuest?
        VIMLocalized(@"settings.disk.resize-note-windows", @"Disks can only be enlarged (up to 2048 GB). Afterward, extend the partition in Windows Disk Management (diskmgmt.msc)."):
        VIMLocalized(@"settings.disk.resize-note-generic", @"Disks can only be enlarged (up to 2048 GB). Afterward, expand the partition inside the virtual machine."),NO);
    [note.widthAnchor constraintEqualToConstant:360].active=YES;
    VIMConfigurationSheet *sheet=[[VIMConfigurationSheet alloc] initWithTitle:VIMLocalized(@"settings.disk.resize-title", @"Resize Virtual Disk") content:VIMColumn(@[grid,note])];
    __block NSUInteger requestedGiB=0;
    sheet.save=^BOOL(NSWindow *window){
        NSString *trimmed=[sizeField.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        NSScanner *scanner=[NSScanner scannerWithString:trimmed];
        long long value=0;
        if(![scanner scanLongLong:&value]||!scanner.isAtEnd||value<=0||value>2048) {
            VIMPresentError([NSError errorWithDomain:@"VirtualIntelMac.Settings" code:1 userInfo:@{NSLocalizedDescriptionKey:VIMLocalized(@"vimmachine.resize-invalid-size", @"Choose a disk size up to 2048 GB.")}],window);
            return NO;
        }
        if((NSUInteger)value<=currentGiB) {
            VIMPresentError([NSError errorWithDomain:@"VirtualIntelMac.Settings" code:1 userInfo:@{NSLocalizedDescriptionKey:VIMLocalized(@"vimmachine.resize-must-be-larger", @"Virtual disks can only be enlarged. Choose a size larger than the current disk capacity.")}],window);
            return NO;
        }
        requestedGiB=(NSUInteger)value;
        return YES;
    };
    __weak typeof(self) weakSelf=self;
    [self presentEditor:sheet completion:^{
        if(requestedGiB>0)[weakSelf runDiskResizeToGiB:requestedGiB];
    }];
}
- (void)runDiskResizeToGiB:(NSUInteger)newGiB {
    if(self.maintenanceWindow||[VIMDiskMaintenance hasActiveOperation])return;
    NSString *qemuImgPath=[VIMMachine resolvedQemuImgPath];
    if(!qemuImgPath.length) {
        VIMPresentError([NSError errorWithDomain:@"VirtualIntelMac.Runtime" code:1 userInfo:@{NSLocalizedDescriptionKey:VIMLocalized(@"creation.missing-qemu-img-runtime", @"The qemu-img disk tool is missing from the application runtime.")}],self.window);
        return;
    }
    NSWindow *window=[[NSWindow alloc] initWithContentRect:NSMakeRect(0,0,420,164) styleMask:NSWindowStyleMaskTitled backing:NSBackingStoreBuffered defer:NO];
    window.title=self.machine.name;window.releasedWhenClosed=NO;
    window.tabbingMode=NSWindowTabbingModeDisallowed;
    NSTextField *title=VIMText(VIMLocalized(@"settings.disk.resizing-title", @"Resizing Disk"),YES);title.font=[NSFont systemFontOfSize:15 weight:NSFontWeightSemibold];
    NSTextField *status=VIMText([NSString stringWithFormat:VIMLocalized(@"settings.disk.resizing-status", @"Enlarging virtual disk to %lu GB…"),(unsigned long)newGiB],NO);status.textColor=NSColor.labelColor;
    NSStackView *identity=VIMColumn(@[title,status]);identity.spacing=4;
    NSStackView *header=[NSStackView stackViewWithViews:@[VIMDiskSymbol(28),identity]];header.spacing=14;header.alignment=NSLayoutAttributeCenterY;
    NSProgressIndicator *progress=[NSProgressIndicator new];progress.style=NSProgressIndicatorStyleBar;progress.indeterminate=YES;[progress startAnimation:nil];
    NSStackView *content=VIMColumn(@[header,progress]);content.spacing=18;content.translatesAutoresizingMaskIntoConstraints=NO;
    [window.contentView addSubview:content];
    [NSLayoutConstraint activateConstraints:@[
        [content.leadingAnchor constraintEqualToAnchor:window.contentView.leadingAnchor constant:24],
        [content.trailingAnchor constraintEqualToAnchor:window.contentView.trailingAnchor constant:-24],
        [content.topAnchor constraintEqualToAnchor:window.contentView.topAnchor constant:24],
        [content.bottomAnchor constraintEqualToAnchor:window.contentView.bottomAnchor constant:-24],
        [header.widthAnchor constraintEqualToAnchor:content.widthAnchor],
        [identity.widthAnchor constraintEqualToAnchor:header.widthAnchor constant:-50],
        [progress.widthAnchor constraintEqualToAnchor:content.widthAnchor]
    ]];
    self.maintenanceWindow=window;
    self.diskActivity=[VIMInstallationActivity beginWithReason:VIMLocalized(@"settings.disk.resizing-activity", @"Resizing a virtual machine disk")];
    [self.window beginSheet:window completionHandler:nil];
    VIMMachine *targetMachine=self.machine;
    __weak typeof(self) weakSelf=self;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
        NSError *resizeError=nil;
        BOOL ok=[targetMachine resizePrimaryDiskToGiB:newGiB qemuImgPath:qemuImgPath error:&resizeError];
        dispatch_async(dispatch_get_main_queue(),^{
            [progress stopAnimation:nil];
            [weakSelf.window endSheet:window];[window orderOut:nil];
            weakSelf.maintenanceWindow=nil;weakSelf.diskActivity=nil;
            if(!weakSelf)return;
            [weakSelf readStorageSizes];
            [weakSelf render];
            [NSNotificationCenter.defaultCenter postNotificationName:@"VIMLibraryChanged" object:nil];
            if(weakSelf.completion)weakSelf.completion();
            if(!ok) {
                VIMPresentError(resizeError,weakSelf.window);
                return;
            }
            NSAlert *done=[NSAlert new];
            done.messageText=VIMLocalized(@"settings.disk.resize-complete-title", @"Virtual disk resized");
            done.informativeText=[NSString stringWithFormat:weakSelf.machine.windowsGuest?
                VIMLocalized(@"settings.disk.resize-complete-windows", @"The virtual disk for “%@” is now %lu GB.\n\nStart Windows, press Win+R, run diskmgmt.msc, right-click the C: volume, and choose Extend Volume to use the added space."):
                VIMLocalized(@"settings.disk.resize-complete-generic", @"The virtual disk for “%@” is now %lu GB. Expand the partition inside the virtual machine to use the added space."),
                weakSelf.machine.name,(unsigned long)newGiB];
            [done addButtonWithTitle:VIMLocalized(@"common.ok", @"OK")];
            VIMPresentAlert(done,weakSelf.window,nil);
        });
    });
}
- (NSView *)sharingContentForHost:(BOOL)host {
    BOOL files=[[self resolvedCategory] isEqual:kVIMSettingsCategoryFileSharing];
    NSDictionary *network=[VIMSession networkDetailsForMachine:self.machine];BOOL shared=[network[@"Mode"] isEqual:@"shared"];
    NSInteger hostVersion=NSProcessInfo.processInfo.operatingSystemVersion.majorVersion;
    NSString *hostSettings=hostVersion>=13?VIMLocalized(@"settings.system-settings-general-sharing", @"System Settings → General → Sharing"):VIMLocalized(@"settings.system-preferences-sharing", @"System Preferences → Sharing");
    if(host) {
        BOOL windowsFileSharing=files&&
            [@[@"tiger",@"leopard",@"snowleopard"] containsObject:self.machine.guest];
        NSString *sharingInstructions=windowsFileSharing?
            VIMLocalized(@"settings.1-on-this-mac-go-to-system-settings-general-sharing", @"1. On this Mac, go to System Settings → General → Sharing. Click the info button next to File Sharing and turn it on. Click Options, turn on SMB sharing, then select your account under Windows File Sharing and enter its password."):
            [NSString stringWithFormat:VIMLocalized(@"settings.1-on-this-mac-open-and-enable", @"1. On this Mac, open %@ and enable %@."),hostSettings,files?VIMLocalized(@"settings.file-sharing", @"File Sharing"):VIMLocalized(@"settings.remote-login", @"Remote Login")];
        NSString *username=[NSUserName() stringByReplacingOccurrencesOfString:@"'" withString:@"'\\''"];
        NSString *hostIP=network[@"HostAddress"];
        NSString *address=hostIP.length?(files?[@"smb://" stringByAppendingString:hostIP]:[NSString stringWithFormat:@"ssh -l '%@' %@",username,hostIP]):@"";
        if(!files&&self.machine.preMetalGuest&&hostIP.length)
            address=[NSString stringWithFormat:@"'/Library/Application Support/Virtual Intel Mac/GuestTools/guest-ssh' -l '%@' %@",username,hostIP];
        NSButton *copy=[self button:files?VIMLocalized(@"settings.copy-address", @"Copy Address"):VIMLocalized(@"settings.copy-command", @"Copy Command") action:@selector(copyConnection:)];copy.identifier=address;
        copy.enabled=address.length>0;
        NSURLComponents *connection=[NSURLComponents new];connection.scheme=files?@"smb":@"ssh";connection.host=hostIP;if(!files)connection.user=NSUserName();
        NSButton *open=[self button:files?VIMLocalized(@"settings.open-in-finder", @"Open in Finder"):VIMLocalized(@"settings.open-in-terminal", @"Open in Terminal") action:@selector(openGuestConnection:)];open.identifier=address.length?connection.URL.absoluteString:@"";open.enabled=[network[@"Connected"] boolValue]&&address.length;
        NSStackView *actions=[NSStackView stackViewWithViews:@[open,copy]];actions.spacing=12;
        return VIMColumn(@[VIMText(files?VIMLocalized(@"settings.open-this-mac-s-files-inside-the-virtual-mac", @"Open this Mac’s files inside the virtual machine"):VIMLocalized(@"settings.connect-to-this-mac-from-the-virtual-mac", @"Connect to this Mac from the virtual machine"),YES),
            VIMText(sharingInstructions,NO),
            [self button:VIMLocalized(@"settings.open-sharing-settings", @"Open Sharing Settings") action:@selector(openSharing:)],
            VIMText(files?VIMLocalized(@"settings.2-in-the-virtual-mac-s-finder-choose-go-connect", @"2. In the virtual machine’s Finder, choose Go → Connect to Server and enter:"):VIMLocalized(@"settings.2-in-the-virtual-mac-s-terminal-run", @"2. In the virtual machine’s Terminal, run:"),NO),
            VIMText(address.length?address:VIMLocalized(@"settings.start-the-virtual-mac-and-connect-its-network-to-discover", @"Start the virtual machine and connect its network to discover this Mac’s address."),NO),actions,VIMText(VIMLocalized(@"settings.use-this-mac-s-account-and-password-not-the-virtual", @"Use this Mac’s account and password, not the virtual machine’s."),NO)]);
    }
    NSString *key=files?@"FileSharingEnabled":@"SSHEnabled";
    NSString *portKey=files?@"FileSharingPort":@"SSHPort";
    NSNumber *port=(self.renderValues?:self.machine.editableConfiguration)[portKey];
    NSButton *enabled=[self toggle:key title:files?VIMLocalized(@"settings.allow-connections-to-this-virtual-mac-s-shared-files", @"Allow connections to this virtual machine’s shared files"):VIMLocalized(@"settings.allow-ssh-connections-to-this-virtual-mac", @"Allow SSH connections to this virtual machine")];
    NSString *address=@"";
    NSString *guestIP=[network[@"GuestAddresses"] firstObject];
    if(!shared)address=guestIP.length?(files?[@"smb://" stringByAppendingString:guestIP]:[NSString stringWithFormat:@"ssh -l '%@' %@",self.guestUsername,guestIP]):@"";
    else if(port)address=files?[VIMSMBService URLForMachine:self.machine].absoluteString:
        [NSString stringWithFormat:@"ssh -p %@ -l '%@' 127.0.0.1",port,self.guestUsername];
    BOOL tigerSharing=files&&[self.machine.guest isEqual:@"tiger"];
    if(tigerSharing&&self.guestUsername.length&&address.length) {
        // A current host can mount Tiger's home share and transfer files,
        // but its server-browser request to Tiger's native Samba can fail.
        // Connect to the actual share rather than enumerating the server.
        NSURLComponents *home=[NSURLComponents new];home.scheme=@"smb";
        home.host=shared?@"127.0.0.1":guestIP;home.port=shared?port:nil;
        home.user=self.guestUsername;home.path=[@"/" stringByAppendingString:self.guestUsername];
        address=home.URL.absoluteString;
    }
    if(!files&&self.machine.preMetalGuest&&address.length){
        NSString *user=[self.guestUsername stringByReplacingOccurrencesOfString:@"'" withString:@"'\\''"];
        // Stock 13F34 advertises AES-GCM but its sshd aborts when using it.
        // Keep period crypto options and the known-host identity VM-scoped;
        // never weaken the user's global SSH configuration.
        address=[NSString stringWithFormat:@"ssh -o HostKeyAlgorithms=+ssh-rsa -c aes128-ctr -o HostKeyAlias=vim-%@ -p %@ -l '%@' '%@'",
            [self.machine.configuration[@"Identifier"] lowercaseString],shared?port:@22,user,shared?@"127.0.0.1":guestIP];
    }
    NSButton *copy=[self button:files?VIMLocalized(@"settings.copy-address", @"Copy Address"):VIMLocalized(@"settings.copy-command", @"Copy Command") action:@selector(copyConnection:)];copy.identifier=address;
    copy.enabled=address.length&&(files||self.guestUsername.length>0);
    NSURLComponents *connection=[NSURLComponents new];connection.scheme=files?@"smb":@"ssh";connection.host=@"127.0.0.1";connection.port=port;if(!files)connection.user=self.guestUsername;
    if(!shared){connection.host=guestIP;connection.port=nil;}
    NSButton *open=[self button:files?VIMLocalized(@"settings.open-in-finder", @"Open in Finder"):VIMLocalized(@"settings.open-in-terminal", @"Open in Terminal") action:@selector(openConnection:)];open.identifier=files||self.machine.preMetalGuest?address:(address.length?connection.URL.absoluteString:@"");open.enabled=[network[@"Connected"] boolValue]&&(!shared||enabled.state==NSControlStateValueOn)&&address.length&&(files||self.guestUsername.length>0);
    NSStackView *actions=[NSStackView stackViewWithViews:@[open,copy]];actions.spacing=12;
    NSString *enableSharing=tigerSharing?VIMLocalized(@"vimmachinesettings.1-in-the-virtual-mac-open-system-preferences-sharing", @"1. In the virtual machine, open System Preferences → Sharing and turn on Windows Sharing for your account."):
        VIMLocalized(@"settings.1-in-the-virtual-mac-open-system-preferences-sharing-and", @"1. In the virtual machine, open System Preferences → Sharing and turn on File Sharing. In Options, enable SMB for your account.");
    NSMutableArray *views=[NSMutableArray arrayWithArray:@[VIMText(files?VIMLocalized(@"settings.open-the-virtual-mac-s-files-on-this-mac", @"Open the virtual machine’s files on this Mac"):VIMLocalized(@"settings.connect-to-the-virtual-mac-with-ssh", @"Connect to the virtual machine with SSH"),YES),
        VIMText(files?enableSharing:VIMLocalized(@"settings.1-in-the-virtual-mac-open-system-preferences-sharing-and-2", @"1. In the virtual machine, open System Preferences → Sharing and turn on Remote Login."),NO)]];
    if(files) {
        [views addObject:[self guestSettingsButton:VIMLocalized(@"settings.open-sharing-in-virtual-mac", @"Open Sharing in Virtual Machine…") pane:@"sharing"]];
    }
    if(!files) {
        NSButton *automatic=[self button:VIMLocalized(@"settings.set-up-remote-login", @"Set Up Remote Login…") action:@selector(enableGuestRemoteLogin:)];
        automatic.enabled=[VIMSession isRunningMachine:self.machine];
        automatic.toolTip=VIMLocalized(@"settings.uses-the-built-in-guest-tools-start-the-virtual-mac", @"Uses the built-in guest tools. Start the virtual machine first.");
        [views addObject:automatic];
        NSTextField *username=[self field:@"GuestUsername" value:self.guestUsername];username.placeholderString=VIMLocalized(@"settings.guest-account-short-name", @"Guest account short name");
        username.accessibilityLabel=VIMLocalized(@"settings.guest-account-short-name", @"Guest account short name");[views addObject:username];
    }
    if(shared)[actions addArrangedSubview:[self button:VIMLocalized(@"settings.advanced", @"Advanced…") action:@selector(toggleAdvancedSharing:)]];
    [views addObjectsFromArray:@[VIMText(files?VIMLocalized(@"settings.2-on-this-mac-connect-using-the-virtual-mac-s", @"2. On this Mac, connect using the virtual machine’s account and password:"):VIMLocalized(@"settings.2-run-this-command-in-terminal-on-this-mac", @"2. Run this command in Terminal on this Mac:"),NO),
        VIMText(!files&&!self.guestUsername.length?VIMLocalized(@"settings.enter-your-guest-account-s-short-name-above", @"Enter your guest account’s short name above."):(address.length?address:VIMLocalized(@"settings.start-the-virtual-mac-and-wait-for-its-network-address", @"Start the virtual machine and wait for its network address.")),NO),actions]];
    if(shared&&enabled.state!=NSControlStateValueOn)[views addObject:VIMText(VIMLocalized(@"settings.local-connections-are-turned-off-enable-them-in-advanced-then", @"Local connections are turned off. Enable them in Advanced, then restart this virtual machine."),NO)];
    if(!shared)[views addObject:VIMText(VIMLocalized(@"settings.connect-directly-using-the-address-above-service-access-is-controlled", @"Connect directly using the address above. Service access is controlled by Sharing and Firewall settings inside the virtual machine; local port forwarding is not used."),NO)];
    return VIMColumn(views);
}
- (NSView *)windowsFileSharingPane {
    NSDictionary *c=self.renderValues?:self.machine.editableConfiguration;
    NSArray<NSDictionary *> *sharedFolders=[c[@"SharedFolders"] isKindOfClass:NSArray.class]?c[@"SharedFolders"]:@[];
    self.sharedFoldersItems=[sharedFolders copy];

    VIMWindowsCapabilities shareCaps=VIMWindowsCapabilitiesForConfiguration(self.machine.guest,c);
    BOOL willUseVirtioFS=VIMWindowsShouldAttachVirtioFS(self.machine.guest,c);

    // Outer framed card matching Hardware's ConfigurationDetailFrame.
    NSBox *outerBox=[NSBox new];
    outerBox.identifier=@"ConfigurationDetailFrame";
    outerBox.boxType=NSBoxCustom;outerBox.borderWidth=0.5;outerBox.borderColor=NSColor.separatorColor;outerBox.cornerRadius=4;
    outerBox.wantsLayer=YES;outerBox.layer.cornerCurve=kCACornerCurveContinuous;
    if(@available(macOS 26.0,*))outerBox.fillColor=NSColor.controlBackgroundColor;
    else outerBox.fillColor=NSColor.clearColor;
    outerBox.contentViewMargins=NSMakeSize(16,14);

    // 1. Heading + active engine badge
    NSTextField *titleLabel=VIMText(VIMLocalized(@"settings.zero-config-shared-folders", @"Shared Folders"),YES);
    NSBox *badgeBox=[NSBox new];
    badgeBox.boxType=NSBoxCustom;badgeBox.cornerRadius=9;badgeBox.borderWidth=0.5;
    badgeBox.wantsLayer=YES;badgeBox.layer.cornerCurve=kCACornerCurveContinuous;
    badgeBox.contentViewMargins=NSMakeSize(8,2);
    NSColor *badgeTint=willUseVirtioFS?NSColor.systemGreenColor:NSColor.secondaryLabelColor;
    badgeBox.fillColor=[badgeTint colorWithAlphaComponent:willUseVirtioFS?0.12:0.10];
    badgeBox.borderColor=[badgeTint colorWithAlphaComponent:willUseVirtioFS?0.35:0.25];
    NSTextField *badgeLabel=[NSTextField labelWithString:willUseVirtioFS
        ?VIMLocalized(@"settings.sharing.badge-virtiofs", @"VirtIO-FS · Drive Z:")
        :VIMLocalized(@"settings.sharing.badge-webdav", @"WebDAV · Drive Z:")];
    badgeLabel.font=[NSFont systemFontOfSize:10.5 weight:NSFontWeightMedium];
    badgeLabel.textColor=willUseVirtioFS?NSColor.systemGreenColor:NSColor.secondaryLabelColor;
    badgeLabel.translatesAutoresizingMaskIntoConstraints=NO;
    [badgeBox.contentView addSubview:badgeLabel];
    [NSLayoutConstraint activateConstraints:@[
        [badgeLabel.leadingAnchor constraintEqualToAnchor:badgeBox.contentView.leadingAnchor],
        [badgeLabel.trailingAnchor constraintEqualToAnchor:badgeBox.contentView.trailingAnchor],
        [badgeLabel.topAnchor constraintEqualToAnchor:badgeBox.contentView.topAnchor],
        [badgeLabel.bottomAnchor constraintEqualToAnchor:badgeBox.contentView.bottomAnchor]
    ]];
    NSView *titleSpacer=[NSView new];
    [titleSpacer setContentHuggingPriority:1 forOrientation:NSLayoutConstraintOrientationHorizontal];
    NSStackView *titleRow=[NSStackView stackViewWithViews:@[titleLabel,titleSpacer,badgeBox]];
    titleRow.alignment=NSLayoutAttributeCenterY;titleRow.spacing=8;

    NSTextField *descLabel=VIMText(willUseVirtioFS
        ?VIMLocalized(@"settings.windows-shared-folders-description-virtiofs", @"Folders added here appear as drive Z: in Windows. You can also drag files onto the window.")
        :VIMLocalized(@"settings.windows-shared-folders-description", @"Folders added here appear as drive Z: in Windows (requires Guest Tools). You can also drag files onto the window."),NO);
    descLabel.font=[NSFont systemFontOfSize:12];

    // 2. Shared Folder Mode selector + concise note
    NSPopUpButton *backendPopup=[NSPopUpButton new];
    backendPopup.accessibilityLabel=VIMLocalized(@"settings.sharing.backend-label", @"Sharing Mode");
    [backendPopup addItemWithTitle:VIMLocalized(@"settings.sharing.backend-auto", @"Automatic (Recommended)")];
    backendPopup.lastItem.representedObject=@"auto";
    [backendPopup addItemWithTitle:VIMLocalized(@"settings.sharing.backend-virtiofs", @"VirtIO-FS (High Speed)")];
    backendPopup.lastItem.representedObject=@"virtiofs";
    [backendPopup addItemWithTitle:VIMLocalized(@"settings.sharing.backend-webdav", @"WebDAV (Compatibility)")];
    backendPopup.lastItem.representedObject=@"webdav";
    NSString *curShareBackend=VIMWindowsSharedFolderBackend(self.machine.guest,c);
    for(NSMenuItem *item in backendPopup.itemArray)if([item.representedObject isEqual:curShareBackend])[backendPopup selectItem:item];
    backendPopup.enabled=shareCaps.hasVirtioFS;
    backendPopup.target=self;backendPopup.action=@selector(sharedFolderBackendChanged:);
    backendPopup.toolTip=VIMLocalized(@"settings.sharing.backend-tooltip", @"Automatically uses the fastest available sharing mode.");
    [backendPopup setContentCompressionResistancePriority:NSLayoutPriorityDefaultLow forOrientation:NSLayoutConstraintOrientationHorizontal];
    NSTextField *backendTitle=[NSTextField labelWithString:VIMLocalized(@"settings.sharing.backend-title", @"Sharing Mode:")];
    backendTitle.font=[NSFont systemFontOfSize:12.5];
    [backendTitle setContentHuggingPriority:NSLayoutPriorityRequired forOrientation:NSLayoutConstraintOrientationHorizontal];
    [backendTitle setContentCompressionResistancePriority:NSLayoutPriorityRequired forOrientation:NSLayoutConstraintOrientationHorizontal];
    NSStackView *backendRow=[NSStackView stackViewWithViews:@[backendTitle,backendPopup]];
    backendRow.spacing=8;backendRow.alignment=NSLayoutAttributeFirstBaseline;

    NSTextField *backendNote=VIMText(shareCaps.hasVirtioFS
        ?VIMLocalized(@"settings.sharing.backend-note", @"Changing the sharing mode takes effect after restart. Folder changes apply immediately.")
        :VIMLocalized(@"settings.sharing.backend-legacy-note", @"This version of Windows uses WebDAV."),NO);
    backendNote.font=[NSFont systemFontOfSize:11];
    backendNote.textColor=NSColor.secondaryLabelColor;

    NSStackView *engineCol=VIMColumn(@[backendRow,backendNote]);
    engineCol.spacing=4;

    // 3. Optional WebDAV network warning banner
    NSString *networkMode=VIMNetworkMode(c);
    BOOL networkConnected=!c[@"NetworkConnected"]||[c[@"NetworkConnected"] boolValue];
    NSBox *warningBox=nil;
    if(!willUseVirtioFS&&(!networkConnected||![networkMode isEqual:@"shared"])) {
        warningBox=[NSBox new];
        warningBox.boxType=NSBoxCustom;warningBox.cornerRadius=8;warningBox.borderWidth=0.5;
        warningBox.wantsLayer=YES;warningBox.layer.cornerCurve=kCACornerCurveContinuous;
        warningBox.borderColor=[NSColor.systemOrangeColor colorWithAlphaComponent:0.45];
        warningBox.fillColor=[NSColor.systemOrangeColor colorWithAlphaComponent:0.10];
        warningBox.contentViewMargins=NSMakeSize(10,8);
        NSImageView *warnIcon=[NSImageView imageViewWithImage:[NSImage imageWithSystemSymbolName:@"exclamationmark.triangle.fill" accessibilityDescription:nil]];
        warnIcon.contentTintColor=NSColor.systemOrangeColor;
        warnIcon.translatesAutoresizingMaskIntoConstraints=NO;
        [warnIcon.widthAnchor constraintEqualToConstant:16].active=YES;
        [warnIcon.heightAnchor constraintEqualToConstant:16].active=YES;
        NSString *warnCopy=![networkMode isEqual:@"shared"]?
            VIMLocalized(@"settings.sharing.requires-shared-network", @"Shared folders require Shared Network. Switch to Shared Network in Hardware → Network."):
            VIMLocalized(@"settings.sharing.network-disconnected", @"Network is disconnected. Connect Shared Network in Hardware → Network to use shared folders.");
        NSTextField *warnLabel=VIMText(warnCopy,NO);
        warnLabel.font=[NSFont systemFontOfSize:11.5];
        warnLabel.textColor=NSColor.labelColor;
        NSButton *openNet=[self button:VIMLocalized(@"settings.sharing.open-network-settings", @"Open Network Settings…") action:@selector(openNetworkSettings:)];
        openNet.controlSize=NSControlSizeSmall;
        openNet.font=[NSFont systemFontOfSize:11];
        NSStackView *warnTextCol=VIMColumn(@[warnLabel,openNet]);warnTextCol.spacing=6;
        NSStackView *warnRow=[NSStackView stackViewWithViews:@[warnIcon,warnTextCol]];
        warnRow.alignment=NSLayoutAttributeTop;warnRow.spacing=8;warnRow.translatesAutoresizingMaskIntoConstraints=NO;
        [warningBox.contentView addSubview:warnRow];
        [NSLayoutConstraint activateConstraints:@[
            [warnRow.leadingAnchor constraintEqualToAnchor:warningBox.contentView.leadingAnchor],
            [warnRow.trailingAnchor constraintEqualToAnchor:warningBox.contentView.trailingAnchor],
            [warnRow.topAnchor constraintEqualToAnchor:warningBox.contentView.topAnchor],
            [warnRow.bottomAnchor constraintEqualToAnchor:warningBox.contentView.bottomAnchor],
            [warnLabel.widthAnchor constraintEqualToAnchor:warnTextCol.widthAnchor]
        ]];
    }

    // 4. Native Shared Folders list card + centered empty state + attached macOS +/− footer
    VIMSharedFoldersListCardView *listBox=[[VIMSharedFoldersListCardView alloc] initWithFrame:NSZeroRect];
    self.sharedFoldersListBox=listBox;

    VIMSharedFoldersTableView *table=[VIMSharedFoldersTableView new];
    table.headerView=nil;table.style=NSTableViewStyleInset;
    table.rowHeight=50;table.intercellSpacing=NSMakeSize(0,2);
    table.gridStyleMask=NSTableViewGridNone;
    table.usesAlternatingRowBackgroundColors=NO;
    table.selectionHighlightStyle=NSTableViewSelectionHighlightStyleRegular;
    table.backgroundColor=NSColor.clearColor;
    table.allowsMultipleSelection=YES;table.allowsEmptySelection=YES;
    table.columnAutoresizingStyle=NSTableViewLastColumnOnlyAutoresizingStyle;
    table.accessibilityLabel=VIMLocalized(@"settings.sharing.table-label", @"Shared Folders");
    NSTableColumn *folderCol=[[NSTableColumn alloc] initWithIdentifier:@"SharedFolder"];
    folderCol.resizingMask=NSTableColumnAutoresizingMask;
    [table addTableColumn:folderCol];
    [table registerForDraggedTypes:@[NSPasteboardTypeFileURL]];
    table.dataSource=self;table.delegate=self;
    table.target=self;table.doubleAction=@selector(revealDoubleClickedSharedFolder:);
    __weak typeof(self) weakSelf=self;
    table.deleteKeyHandler=^{
        [weakSelf removeSelectedSharedFolders:nil];
    };
    table.dragHighlightHandler=^(BOOL active){
        VIMConfigurationWindow *s=weakSelf;
        if(!s||!s.sharedFoldersListBox)return;
        s.sharedFoldersListBox.dragHighlighted=active;
    };
    self.sharedFoldersContextMenu=[NSMenu new];
    self.sharedFoldersContextMenu.autoenablesItems=NO;
    self.sharedFoldersContextMenu.delegate=self;
    table.menu=self.sharedFoldersContextMenu;
    self.sharedFoldersTable=table;

    NSScrollView *listScroll=[NSScrollView new];
    listScroll.borderType=NSNoBorder;listScroll.drawsBackground=NO;
    listScroll.hasVerticalScroller=YES;listScroll.autohidesScrollers=YES;
    listScroll.documentView=table;
    listScroll.translatesAutoresizingMaskIntoConstraints=NO;

    // Centered empty state (non-hit-testing so drops hit the table directly)
    VIMSharedFoldersEmptyView *emptyView=[VIMSharedFoldersEmptyView new];
    emptyView.translatesAutoresizingMaskIntoConstraints=NO;
    NSImageView *emptyIcon=[NSImageView imageViewWithImage:[NSImage imageWithSystemSymbolName:@"folder.badge.plus" accessibilityDescription:nil]];
    emptyIcon.symbolConfiguration=[NSImageSymbolConfiguration configurationWithPointSize:24 weight:NSFontWeightLight];
    emptyIcon.contentTintColor=NSColor.tertiaryLabelColor;
    NSTextField *emptyTitle=[NSTextField labelWithString:VIMLocalized(@"settings.sharing.empty-title", @"No Shared Folders")];
    emptyTitle.font=[NSFont systemFontOfSize:13 weight:NSFontWeightMedium];
    emptyTitle.textColor=NSColor.secondaryLabelColor;
    emptyTitle.alignment=NSTextAlignmentCenter;
    NSTextField *emptySubtitle=VIMText(VIMLocalized(@"settings.sharing.empty-subtitle", @"Click + or drag folders here to share with Windows."),NO);
    emptySubtitle.font=[NSFont systemFontOfSize:11.5];
    emptySubtitle.textColor=NSColor.tertiaryLabelColor;
    emptySubtitle.alignment=NSTextAlignmentCenter;
    NSStackView *emptyStack=[NSStackView stackViewWithViews:@[emptyIcon,emptyTitle,emptySubtitle]];
    emptyStack.orientation=NSUserInterfaceLayoutOrientationVertical;
    emptyStack.alignment=NSLayoutAttributeCenterX;emptyStack.spacing=4;
    emptyStack.translatesAutoresizingMaskIntoConstraints=NO;
    [emptyView addSubview:emptyStack];
    [NSLayoutConstraint activateConstraints:@[
        [emptyStack.centerXAnchor constraintEqualToAnchor:emptyView.centerXAnchor],
        [emptyStack.centerYAnchor constraintEqualToAnchor:emptyView.centerYAnchor],
        [emptyStack.leadingAnchor constraintGreaterThanOrEqualToAnchor:emptyView.leadingAnchor constant:20],
        [emptyStack.trailingAnchor constraintLessThanOrEqualToAnchor:emptyView.trailingAnchor constant:-20]
    ]];
    self.sharedFoldersEmptyView=emptyView;

    NSBox *footerSeparator=[NSBox new];
    footerSeparator.boxType=NSBoxCustom;footerSeparator.borderWidth=0;
    footerSeparator.fillColor=NSColor.separatorColor;
    footerSeparator.translatesAutoresizingMaskIntoConstraints=NO;

    NSBox *footerBar=[NSBox new];
    footerBar.boxType=NSBoxCustom;footerBar.borderWidth=0;
    footerBar.fillColor=NSColor.controlBackgroundColor;
    footerBar.contentViewMargins=NSZeroSize;
    footerBar.translatesAutoresizingMaskIntoConstraints=NO;

    NSImage *plusImg=[[NSImage imageWithSystemSymbolName:@"plus" accessibilityDescription:VIMLocalized(@"settings.sharing.add-tooltip", @"Add shared folder…")] imageWithSymbolConfiguration:[NSImageSymbolConfiguration configurationWithPointSize:11 weight:NSFontWeightMedium]];
    NSImage *minusImg=[[NSImage imageWithSystemSymbolName:@"minus" accessibilityDescription:VIMLocalized(@"settings.sharing.remove-tooltip", @"Remove selected shared folder")] imageWithSymbolConfiguration:[NSImageSymbolConfiguration configurationWithPointSize:11 weight:NSFontWeightMedium]];
    NSSegmentedControl *actions=[NSSegmentedControl segmentedControlWithImages:@[plusImg,minusImg]
                                                                  trackingMode:NSSegmentSwitchTrackingMomentary
                                                                        target:self
                                                                        action:@selector(sharedFoldersSegmentClicked:)];
    actions.segmentStyle=NSSegmentStyleSmallSquare;
    actions.controlSize=NSControlSizeSmall;
    [actions setWidth:26 forSegment:0];
    [actions setWidth:26 forSegment:1];
    [actions setToolTip:VIMLocalized(@"settings.sharing.add-tooltip", @"Add shared folder…") forSegment:0];
    [actions setToolTip:VIMLocalized(@"settings.sharing.remove-tooltip", @"Remove selected shared folder") forSegment:1];
    actions.translatesAutoresizingMaskIntoConstraints=NO;
    self.sharedFoldersActions=actions;

    NSTextField *footerLabel=[NSTextField labelWithString:@""];
    footerLabel.font=[NSFont systemFontOfSize:11];
    footerLabel.textColor=NSColor.secondaryLabelColor;
    footerLabel.lineBreakMode=NSLineBreakByTruncatingTail;
    footerLabel.alignment=NSTextAlignmentRight;
    footerLabel.translatesAutoresizingMaskIntoConstraints=NO;
    [footerLabel setContentCompressionResistancePriority:NSLayoutPriorityDefaultLow forOrientation:NSLayoutConstraintOrientationHorizontal];
    self.sharedFoldersFooterLabel=footerLabel;

    [footerBar.contentView addSubview:actions];
    [footerBar.contentView addSubview:footerLabel];
    [NSLayoutConstraint activateConstraints:@[
        [footerBar.heightAnchor constraintEqualToConstant:30],
        [actions.leadingAnchor constraintEqualToAnchor:footerBar.contentView.leadingAnchor constant:8],
        [actions.centerYAnchor constraintEqualToAnchor:footerBar.contentView.centerYAnchor],
        [footerLabel.leadingAnchor constraintGreaterThanOrEqualToAnchor:actions.trailingAnchor constant:10],
        [footerLabel.trailingAnchor constraintEqualToAnchor:footerBar.contentView.trailingAnchor constant:-10],
        [footerLabel.centerYAnchor constraintEqualToAnchor:footerBar.contentView.centerYAnchor]
    ]];

    [listBox addSubview:listScroll];
    [listBox addSubview:emptyView];
    [listBox addSubview:footerSeparator];
    [listBox addSubview:footerBar];
    [NSLayoutConstraint activateConstraints:@[
        [listScroll.leadingAnchor constraintEqualToAnchor:listBox.leadingAnchor],
        [listScroll.trailingAnchor constraintEqualToAnchor:listBox.trailingAnchor],
        [listScroll.topAnchor constraintEqualToAnchor:listBox.topAnchor],
        [listScroll.bottomAnchor constraintEqualToAnchor:footerSeparator.topAnchor],
        [emptyView.leadingAnchor constraintEqualToAnchor:listScroll.leadingAnchor],
        [emptyView.trailingAnchor constraintEqualToAnchor:listScroll.trailingAnchor],
        [emptyView.topAnchor constraintEqualToAnchor:listScroll.topAnchor],
        [emptyView.bottomAnchor constraintEqualToAnchor:listScroll.bottomAnchor],
        [footerSeparator.leadingAnchor constraintEqualToAnchor:listBox.leadingAnchor],
        [footerSeparator.trailingAnchor constraintEqualToAnchor:listBox.trailingAnchor],
        [footerSeparator.heightAnchor constraintEqualToConstant:0.5],
        [footerSeparator.bottomAnchor constraintEqualToAnchor:footerBar.topAnchor],
        [footerBar.leadingAnchor constraintEqualToAnchor:listBox.leadingAnchor],
        [footerBar.trailingAnchor constraintEqualToAnchor:listBox.trailingAnchor],
        [footerBar.bottomAnchor constraintEqualToAnchor:listBox.bottomAnchor]
    ]];

    // Assemble outer card vertically with listBox expanding to fill remaining space
    NSView *container=outerBox.contentView;
    NSButton *enabled=[self toggle:@"SharedFoldersEnabled" title:VIMLocalized(@"settings.enable-shared-folders", @"Enable Shared Folders")];
    NSMutableArray<NSView *> *topViews=[NSMutableArray arrayWithObjects:titleRow,enabled,descLabel,engineCol,nil];
    if(warningBox)[topViews addObject:warningBox];
    for(NSView *v in topViews){v.translatesAutoresizingMaskIntoConstraints=NO;[container addSubview:v];}
    listBox.translatesAutoresizingMaskIntoConstraints=NO;[container addSubview:listBox];

    NSMutableArray<NSLayoutConstraint *> *cs=[NSMutableArray new];
    NSView *prev=nil;
    for(NSUInteger i=0;i<topViews.count;i++) {
        NSView *v=topViews[i];
        [cs addObject:[v.leadingAnchor constraintEqualToAnchor:container.leadingAnchor]];
        [cs addObject:[v.trailingAnchor constraintEqualToAnchor:container.trailingAnchor]];
        if(!prev)[cs addObject:[v.topAnchor constraintEqualToAnchor:container.topAnchor]];
        else {
            CGFloat gap=(i==1)?4:10;
            [cs addObject:[v.topAnchor constraintEqualToAnchor:prev.bottomAnchor constant:gap]];
        }
        prev=v;
    }
    [cs addObjectsFromArray:@[
        [backendNote.widthAnchor constraintEqualToAnchor:engineCol.widthAnchor],
        [listBox.leadingAnchor constraintEqualToAnchor:container.leadingAnchor],
        [listBox.trailingAnchor constraintEqualToAnchor:container.trailingAnchor],
        [listBox.topAnchor constraintEqualToAnchor:prev.bottomAnchor constant:12],
        [listBox.bottomAnchor constraintEqualToAnchor:container.bottomAnchor],
        [listBox.heightAnchor constraintGreaterThanOrEqualToConstant:120]
    ]];
    [NSLayoutConstraint activateConstraints:cs];

    [self updateSharedFoldersChrome];
    return outerBox;
}
- (NSView *)sharing {
    NSString *category=[self resolvedCategory];
    if(self.machine.windowsGuest) {
        if([category isEqual:kVIMSettingsCategoryClipboard]) {
            NSView *pane=[NSView new];NSButton *enabled=[self toggle:@"ClipboardSyncEnabled" title:VIMLocalized(@"settings.share-clipboard-text-and-images-with-this-mac", @"Share clipboard (text and images) with this Mac")];
            enabled.translatesAutoresizingMaskIntoConstraints=NO;[pane addSubview:enabled];
            [NSLayoutConstraint activateConstraints:@[[enabled.leadingAnchor constraintEqualToAnchor:pane.leadingAnchor constant:24],
                [enabled.centerYAnchor constraintEqualToAnchor:pane.centerYAnchor],
                [enabled.trailingAnchor constraintLessThanOrEqualToAnchor:pane.trailingAnchor constant:-20]]];
            NSTabView *tabs=[NSTabView new];tabs.tabViewType=NSTopTabsBezelBorder;
            NSTabViewItem *item=[[NSTabViewItem alloc] initWithIdentifier:@"guest"];
            item.label=VIMLocalized(@"settings.windows-guest", @"Windows");item.view=pane;[tabs addTabViewItem:item];return VIMStyledConfigurationTabs(tabs);
        }
        if([category isEqual:kVIMSettingsCategoryFileSharing])return [self windowsFileSharingPane];
    }
    if([category isEqual:kVIMSettingsCategoryClipboard]) {
        NSView *pane=[NSView new];NSButton *enabled=[self toggle:@"ClipboardEnabled" title:VIMLocalized(@"settings.share-copied-text-with-this-mac", @"Share copied text with this Mac")];
        enabled.translatesAutoresizingMaskIntoConstraints=NO;[pane addSubview:enabled];
        [NSLayoutConstraint activateConstraints:@[[enabled.leadingAnchor constraintEqualToAnchor:pane.leadingAnchor constant:24],
            [enabled.centerYAnchor constraintEqualToAnchor:pane.centerYAnchor],
            [enabled.trailingAnchor constraintLessThanOrEqualToAnchor:pane.trailingAnchor constant:-20]]];
        NSTabView *tabs=[NSTabView new];tabs.tabViewType=NSTopTabsBezelBorder;
        NSTabViewItem *item=[[NSTabViewItem alloc] initWithIdentifier:@"guest"];
        item.label=VIMLocalized(@"settings.virtual-mac", @"Virtual Machine");item.view=pane;[tabs addTabViewItem:item];return VIMStyledConfigurationTabs(tabs);
    }
    NSTabView *tabs=[NSTabView new];tabs.identifier=@"SharingDirections";tabs.tabViewType=NSTopTabsBezelBorder;
    tabs.accessibilityLabel=VIMLocalized(@"settings.which-mac-to-connect-to", @"Which Mac to connect to");
    for(NSNumber *host in @[@YES,@NO]) {
        NSTabViewItem *item=[[NSTabViewItem alloc] initWithIdentifier:host.boolValue?@"host":@"guest"];
        item.label=host.boolValue?VIMLocalized(@"settings.this-mac", @"This Mac"):VIMLocalized(@"settings.virtual-mac", @"Virtual Machine");
        NSView *pane=[self sharingContentForHost:host.boolValue];VIMAlignFormBaselines(pane);
        item.view=VIMSharingScrollPane(pane);[tabs addTabViewItem:item];
    }
    [tabs selectTabViewItemAtIndex:self.hostFiles?0:1];tabs.delegate=self;return VIMStyledConfigurationTabs(tabs);
}
- (BOOL)tabView:(NSTabView *)tabView shouldSelectTabViewItem:(NSTabViewItem *)item {
    [self.window makeFirstResponder:nil];return !self.invalidField;
}
- (void)tabView:(NSTabView *)tabView didSelectTabViewItem:(NSTabViewItem *)item {
    self.hostFiles=[item.identifier isEqual:@"host"];
}
- (void)presentEditor:(VIMConfigurationSheet *)sheet {
    [self presentEditor:sheet completion:nil];
}
- (void)presentEditor:(VIMConfigurationSheet *)sheet completion:(void (^)(void))completion {
    if(self.window.attachedSheet)return;
    self.editorSheet=sheet;__weak typeof(self) weakSelf=self;
    [self.window beginSheet:sheet.window completionHandler:^(NSModalResponse response){
        (void)response;
        weakSelf.editorSheet=nil;
        if(completion)completion();
    }];
}
- (void)toggleAdvancedSharing:(id)sender {
    [self.window makeFirstResponder:nil];if(self.invalidField)return;
    BOOL files=[[self resolvedCategory] isEqual:kVIMSettingsCategoryFileSharing];NSString *key=files?@"FileSharingEnabled":@"SSHEnabled",*portKey=files?@"FileSharingPort":@"SSHPort";
    NSDictionary *c=self.renderValues?:self.machine.editableConfiguration;
    BOOL wasEnabled=c[key]?[c[key] boolValue]:YES;
    NSButton *allowed=[NSButton checkboxWithTitle:files?VIMLocalized(@"settings.allow-connections-to-shared-files", @"Allow connections to shared files"):VIMLocalized(@"settings.allow-ssh-connections", @"Allow SSH connections") target:nil action:nil];allowed.state=wasEnabled;
    NSString *initialPort=VIMSuggestedForwardPort(portKey,c,self.machine.URL).stringValue?:@"";
    NSTextField *field=[NSTextField textFieldWithString:initialPort];[field.widthAnchor constraintEqualToConstant:100].active=YES;
    NSGridView *grid=[NSGridView gridViewWithViews:@[@[[NSTextField labelWithString:VIMLocalized(@"settings.local-port", @"Local port:")],field]]];grid.columnSpacing=12;
    grid.rowAlignment=NSGridRowAlignmentFirstBaseline;
    [grid columnAtIndex:0].width=80;[grid columnAtIndex:0].xPlacement=NSGridCellPlacementTrailing;[grid columnAtIndex:1].xPlacement=NSGridCellPlacementLeading;
    [grid.widthAnchor constraintEqualToConstant:240].active=YES;
    NSTextField *explanation=VIMText(VIMLocalized(@"settings.accessible-only-from-this-mac-changes-take-effect-at-the", @"Accessible only from this Mac. Changes take effect at the next start."),NO);
    [explanation.widthAnchor constraintEqualToConstant:360].active=YES;
    VIMConfigurationSheet *sheet=[[VIMConfigurationSheet alloc] initWithTitle:files?VIMLocalized(@"settings.file-sharing-advanced", @"File Sharing — Advanced"):VIMLocalized(@"settings.remote-login-advanced", @"Remote Login — Advanced")
        content:VIMColumn(@[allowed,grid,explanation])];
    __weak typeof(self) weakSelf=self;
    sheet.save=^BOOL(NSWindow *window){
        BOOL enabled=allowed.state==NSControlStateValueOn;
        NSMutableDictionary *changes=[NSMutableDictionary dictionary];
        if(enabled!=wasEnabled)changes[key]=@(enabled);
        // A suggestion is not an assignment. Preserve any custom port set
        // while the sheet was open unless the user edited that field.
        NSNumber *current=weakSelf.machine.editableConfiguration[portKey];
        NSError *error=nil;
        if(![field.stringValue isEqual:initialPort]||(enabled&&!wasEnabled&&!current)) {
            NSScanner *scanner=[NSScanner scannerWithString:field.stringValue];long long value=0;
            if(![scanner scanLongLong:&value]||!scanner.isAtEnd||value<1024||value>65535)
                error=[NSError errorWithDomain:@"VirtualIntelMac.Settings" code:1 userInfo:@{NSLocalizedDescriptionKey:VIMLocalized(@"settings.enter-a-local-port-from-1024-to-65535", @"Enter a local port from 1024 to 65535.")}];
            else if(![current isEqual:@(value)])changes[portKey]=@(value);
        }
        if(!error&&!changes.count)return YES;
        if(!error)[weakSelf.machine saveSettings:changes error:&error];
        if(error){VIMPresentError(error,window);return NO;}
        [weakSelf render];return YES;
    };[self presentEditor:sheet];
}
- (NSPopUpButton *)audioPopup:(BOOL)input {
    NSPopUpButton *popup=[NSPopUpButton new];popup.identifier=input?@"AudioInputDevice":@"AudioOutputDevice";
    popup.target=self;popup.action=@selector(audioChanged:);[popup.widthAnchor constraintEqualToConstant:240].active=YES;
    [popup addItemWithTitle:VIMLocalized(@"app.default", @"Default")];popup.lastItem.representedObject=@"default";
    NSString *selected=VIMAudioSelection(self.machine.editableConfiguration,input);
    for(NSDictionary *device in VIMHostAudioDevices(input)) {
        [popup addItemWithTitle:device[@"Name"]];popup.lastItem.representedObject=device[@"UID"];
    }
    NSMenuItem *choice=nil;for(NSMenuItem *item in popup.itemArray)if([item.representedObject isEqual:selected])choice=item;
    if(!choice&&![selected isEqual:@"disabled"]){[popup addItemWithTitle:VIMLocalized(@"settings.selected-device-disconnected", @"Selected Device (Disconnected)")];choice=popup.lastItem;choice.representedObject=selected;}
    [popup.menu addItem:NSMenuItem.separatorItem];
    [popup addItemWithTitle:VIMLocalized(@"settings.disconnected", @"Disconnected")];popup.lastItem.representedObject=@"disabled";
    if([selected isEqual:@"disabled"])choice=popup.lastItem;
    [popup selectItem:choice];return popup;
}
- (void)audioChanged:(NSPopUpButton *)sender {
    [self commitSettings:@{@"AudioEnabled":@YES,sender.identifier:sender.selectedItem.representedObject}];
}
- (void)networkChanged:(NSPopUpButton *)sender {
    BOOL connected=sender.indexOfSelectedItem!=0;
    NSString *mode=connected?@[@"shared",@"host",@"bridged"][sender.indexOfSelectedItem-1]:VIMNetworkMode(self.machine.editableConfiguration);
    [VIMSession changeNetworkMode:mode connected:connected machine:self.machine window:self.window completion:^(NSError *error){
        if(error){VIMPresentError(error,self.window);[self render];}
    }];
}
- (void)bridgeChanged:(NSPopUpButton *)sender {
    if([self commitSettings:@{@"BridgeInterface":sender.selectedItem.representedObject?:@""}]) {
        if([VIMSession isRunningMachine:self.machine]) {
            NSAlert *alert=[NSAlert new];alert.messageText=VIMLocalized(@"settings.restart-to-change-the-bridge-interface", @"Restart to change the bridge interface");alert.informativeText=VIMLocalized(@"settings.your-selection-is-saved-for-the-next-start", @"Your selection is saved for the next start.");[alert addButtonWithTitle:VIMLocalized(@"common.ok", @"OK")];VIMPresentAlert(alert,self.window,nil);
        }[self render];
    }
}
- (void)generateMAC:(NSButton *)sender {
    uint8_t bytes[6];arc4random_buf(bytes,sizeof(bytes));bytes[0]=(bytes[0]|2)&0xfe;
    NSTextField *field=(id)sender.cell.representedObject;
    field.stringValue=[NSString stringWithFormat:@"%02X:%02X:%02X:%02X:%02X:%02X",bytes[0],bytes[1],bytes[2],bytes[3],bytes[4],bytes[5]];
}
- (void)networkAdvanced:(id)sender {
    NSTextField *mac=[NSTextField textFieldWithString:VIMNetworkMACAddress(self.machine.editableConfiguration)];[mac.widthAnchor constraintEqualToConstant:175].active=YES;
    NSButton *generate=[self button:VIMLocalized(@"ui.generate", @"Generate") action:@selector(generateMAC:)];generate.cell.representedObject=mac;
    NSStackView *macRow=[NSStackView stackViewWithViews:@[mac,generate]];macRow.spacing=12;
    macRow.alignment=NSLayoutAttributeFirstBaseline;
    NSString *model=VIMNetworkDeviceModel(self.machine.guest,self.machine.editableConfiguration);
    BOOL virtio=[model isEqual:@"virtio-net-pci"],realtek=[model isEqual:@"rtl8139"],e1000=[model isEqual:@"e1000"],e1000e=[model isEqual:@"e1000e"];
    NSPopUpButton *type=[NSPopUpButton new];[type addItemWithTitle:virtio?@"VirtIO Network":realtek?@"Realtek RTL8139 Fast Ethernet":e1000e?@"Intel 82574L Gigabit Ethernet":(e1000?@"Intel 82540EM Gigabit Ethernet":@"Intel 82545EM Gigabit Ethernet")];
    type.toolTip=virtio?@"QEMU virtio-net-pci · PCI 1AF4:1041":realtek?@"QEMU rtl8139 · PCI 10EC:8139":e1000e?@"QEMU e1000e · PCI 8086:10D3":(e1000?@"QEMU e1000 · PCI 8086:100E":@"QEMU e1000-82545em · PCI 8086:100F");
    NSGridView *grid=[NSGridView gridViewWithViews:@[@[[NSTextField labelWithString:VIMLocalized(@"settings.mac-address", @"MAC:")],macRow],@[[NSTextField labelWithString:VIMLocalized(@"settings.type", @"Type:")],type]]];grid.rowSpacing=16;grid.columnSpacing=12;[grid columnAtIndex:0].xPlacement=NSGridCellPlacementTrailing;
    // A stack's bounds and a popup's bezel are not text baselines. Align the
    // captions with the actual editable/control text, not their outer frames.
    for(NSInteger row=0;row<2;row++) {
        NSGridCell *caption=[grid cellAtColumnIndex:0 rowIndex:row];
        caption.yPlacement=NSGridCellPlacementNone;
        caption.customPlacementConstraints=@[[caption.contentView.firstBaselineAnchor constraintEqualToAnchor:(row==0?mac:type).firstBaselineAnchor]];
    }
    VIMConfigurationSheet *sheet=[[VIMConfigurationSheet alloc] initWithTitle:VIMLocalized(@"ui.network-advanced", @"Network — Advanced") content:VIMColumn(@[grid,VIMText(VIMLocalized(@"settings.changes-take-effect-the-next-time-this-mac-starts", @"Changes take effect the next time this virtual machine starts."),NO)])];
    __weak typeof(self) weakSelf=self;
    sheet.save=^BOOL(NSWindow *window){
        NSError *error=nil;
        if(!VIMNetworkMACAddressIsValid(mac.stringValue))error=[NSError errorWithDomain:@"VirtualIntelMac.Settings" code:1 userInfo:@{NSLocalizedDescriptionKey:VIMLocalized(@"settings.enter-a-valid-mac-address-such-as-52-54-00", @"Enter a valid MAC address, such as 52:54:00:12:34:56. Use a unicast address unique to this network.")}];
        if(!error)[weakSelf.machine saveSettings:@{@"MACAddress":mac.stringValue.uppercaseString} error:&error];
        if(error){VIMPresentError(error,window);return NO;}[weakSelf render];return YES;
    };[self presentEditor:sheet];
}
- (void)opticalChanged:(NSPopUpButton *)sender {
    NSInteger action=sender.selectedItem.tag;[sender selectItemAtIndex:0];
    if(action==1)[VIMSession chooseImageForMachine:self.machine slot:(NSUInteger)sender.tag window:self.window];
    else if(action==2)[VIMSession ejectImageForMachine:self.machine slot:(NSUInteger)sender.tag window:self.window];
}
- (NSButton *)guestSettingsButton:(NSString *)title pane:(NSString *)pane {
    NSButton *button=[self button:title action:@selector(openGuestSettings:)];button.identifier=pane;
    button.enabled=[VIMSession isRunningMachine:self.machine];
    button.toolTip=VIMLocalized(@"settings.uses-the-built-in-guest-tools-start-the-virtual-mac-2", @"Uses the built-in guest tools. Start the virtual machine and sign in first.");return button;
}
- (void)openGuestSettings:(NSButton *)sender {
    sender.enabled=NO;
    [VIMSession openGuestPreferences:sender.identifier machine:self.machine completion:^(NSError *error){
        sender.enabled=[VIMSession isRunningMachine:self.machine];
        if(error){VIMPresentError(error,self.window);return;}
        [VIMSession showMachineWindow:self.machine];
    }];
}
- (BOOL)includeMissingForwardPort:(NSMutableDictionary *)settings {
    NSString *portKey=[settings[@"SSHEnabled"] boolValue]?@"SSHPort":
        ([settings[@"FileSharingEnabled"] boolValue]?@"FileSharingPort":nil);
    if(!portKey)return YES;
    NSDictionary *current=self.machine.editableConfiguration;
    if(current[portKey])return YES;
    NSNumber *port=VIMSuggestedForwardPort(portKey,current,self.machine.URL);
    if(!port) {
        VIMPresentError([NSError errorWithDomain:@"VirtualIntelMac.Settings" code:1 userInfo:@{
            @"Setting":portKey,NSLocalizedDescriptionKey:VIMLocalized(@"ui.no-local-connection-ports-are-available-close-unused-virtual-macs-or-network", @"No local connection ports are available. Close unused virtual machines or network services, then try again.")
        }],self.window);
        return NO;
    }
    settings[portKey]=port;
    return YES;
}
- (void)enableGuestRemoteLogin:(NSButton *)sender {
    sender.enabled=NO;
    [VIMSession enableGuestRemoteLogin:self.machine completion:^(NSError *error){
        sender.enabled=YES;
        if(error){VIMPresentError(error,self.window);return;}
        NSError *saveError=nil;
        NSMutableDictionary *settings=[@{@"SSHEnabled":@YES} mutableCopy];
        if(![self includeMissingForwardPort:settings])return;
        if(![self.machine saveSettings:settings error:&saveError]){VIMPresentError(saveError,self.window);return;}
        [self render];
        NSAlert *alert=[NSAlert new];alert.messageText=VIMLocalized(@"settings.remote-login-is-on", @"Remote Login is on");
        BOOL restart=![self.machine.configuration[@"SSHEnabled"] boolValue]||
            ![self.machine.configuration[@"SSHPort"] isEqual:self.machine.editableConfiguration[@"SSHPort"]];
        alert.informativeText=restart?VIMLocalized(@"settings.remote-login-is-enabled-in-the-virtual-mac-you-previously", @"Remote Login is enabled in the virtual machine. You previously turned off or changed its local connection port; restart the virtual machine to apply that change, then use the command shown here."):
            VIMLocalized(@"settings.remote-login-is-enabled-use-the-command-shown-here-with", @"Remote Login is enabled. Use the command shown here with your virtual machine’s account and password—there’s no need to restart.");
        [alert addButtonWithTitle:VIMLocalized(@"common.ok", @"OK")];VIMPresentAlert(alert,self.window,nil);
    }];
}
- (void)render {
    if(self.maintenanceWindow)return;
    // Show one consistent projection and identify any blocked pending group
    // once, even when a pane builds several controls from that projection.
    NSError *error=nil;
    self.renderValues=[self.machine editableConfigurationWithError:&error];
    @try { [self renderWithSettingsError:error]; }
    @finally { self.renderValues=nil; }
}
- (void)renderWithSettingsError:(NSError *)error {
    // AppKit can finish laying out an outgoing table during a section switch.
    // Retire its callbacks before replacing the body; each table also owns
    // its immutable row model instead of consulting the new section's list.
    self.sidebar.delegate=nil;self.sidebar.dataSource=nil;self.sidebar=nil;
    [self detachSharedFoldersUI];
    NSArray<NSString *> *cats=nil;
    NSUInteger selectedRow=0;
    NSString *activeCategory=@"";
    if(![self.section isEqual:kVIMSettingsSectionGeneral]) {
        cats=self.categories;
        activeCategory=[self resolvedCategory];
        self.selectedCategory=activeCategory;
        NSUInteger idx=[cats indexOfObject:activeCategory];
        selectedRow=(idx==NSNotFound)?0:idx;
    }
    NSSet<NSString *> *restorableCategories=[NSSet setWithArray:@[
        kVIMSettingsCategoryCPUMemory,
        kVIMSettingsCategoryGraphics,
        kVIMSettingsCategoryInput,
        kVIMSettingsCategoryNetwork,
        kVIMSettingsCategorySound,
        kVIMSettingsCategoryBattery,
    ]];
    BOOL hasRestore=[self.section isEqual:kVIMSettingsSectionHardware]&&[restorableCategories containsObject:activeCategory];
    CGFloat height=[self.section isEqual:kVIMSettingsSectionGeneral]?380:([self.section isEqual:kVIMSettingsSectionHardware]?460:490);
    // All panes share one width; long popup titles must not resize the window.
    CGFloat width=kVIMSettingsWindowWidth;
    NSRect frame=self.window.frame;CGFloat top=NSMaxY(frame);[self.window setContentSize:NSMakeSize(width,height)];frame=self.window.frame;frame.origin.y=top-NSHeight(frame);[self.window setFrame:frame display:YES];
    self.fields=[NSMutableDictionary dictionary];self.descriptionEditor=nil;
    self.refreshPreview=nil;
    self.memorySlider=nil;self.memoryValue=nil;self.memoryStepper=nil;
    self.metalFXSharpnessSlider=nil;self.metalFXSharpnessValue=nil;
    self.fsrSharpnessSlider=nil;self.fsrSharpnessValue=nil;
    VIMConfigurationDocument *content=[VIMConfigurationDocument new];content.drawsWindowBackground=YES;self.window.contentView=content;
    self.feedback=VIMText(error.localizedDescription?:@"",NO);self.feedback.textColor=NSColor.systemRedColor;
    self.feedback.translatesAutoresizingMaskIntoConstraints=NO;[content addSubview:self.feedback];
    CGFloat left=24;
    if(![self.section isEqual:kVIMSettingsSectionGeneral]) {
        NSScrollView *sidebar=[VIMFixedSidebarScroll new];sidebar.translatesAutoresizingMaskIntoConstraints=NO;
        sidebar.contentView=[VIMFixedSidebarClip new];
        sidebar.borderType=NSLineBorder;sidebar.hasVerticalScroller=NO;sidebar.hasHorizontalScroller=NO;
        sidebar.verticalScrollElasticity=NSScrollElasticityNone;
        sidebar.horizontalScrollElasticity=NSScrollElasticityNone;
        VIMConfigurationSidebar *table=[VIMConfigurationSidebar new];table.categories=cats;self.sidebar=table;
        table.headerView=nil;table.style=NSTableViewStylePlain;table.rowHeight=40;table.intercellSpacing=NSZeroSize;table.selectionHighlightStyle=NSTableViewSelectionHighlightStyleRegular;table.backgroundColor=NSColor.textBackgroundColor;
        table.allowsEmptySelection=NO;table.allowsMultipleSelection=NO;
        NSTableColumn *column=[[NSTableColumn alloc] initWithIdentifier:@"category"];column.width=187;[table addTableColumn:column];
        table.columnAutoresizingStyle=NSTableViewLastColumnOnlyAutoresizingStyle;table.accessibilityLabel=[self.section isEqual:kVIMSettingsSectionHardware]?VIMLocalized(@"settings.hardware-categories", @"Hardware categories"):VIMLocalized(@"settings.sharing-categories", @"Sharing categories");
        table.dataSource=self;sidebar.documentView=table;[content addSubview:sidebar];
        [NSLayoutConstraint activateConstraints:@[[sidebar.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:12],
            [sidebar.topAnchor constraintEqualToAnchor:content.topAnchor constant:12],[sidebar.bottomAnchor constraintEqualToAnchor:content.bottomAnchor constant:-12],
            [sidebar.widthAnchor constraintEqualToConstant:189]]];
        // With empty selection disallowed, AppKit may select row zero while
        // attaching the data source. Establish the intended category before
        // observing changes, rather than reentering render during setup.
        if(cats.count)[table selectRowIndexes:[NSIndexSet indexSetWithIndex:selectedRow] byExtendingSelection:NO];table.delegate=self;left=213;
        // Rebuilding the pane must not leave first responder on the discarded
        // table, which makes the newly selected row immediately turn inactive.
        [self.window makeFirstResponder:table];
        if([self.section isEqual:kVIMSettingsSectionSharing]) {
            self.feedback.hidden=!error;
            if(error) [NSLayoutConstraint activateConstraints:@[
                [self.feedback.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:left],
                [self.feedback.trailingAnchor constraintEqualToAnchor:content.trailingAnchor constant:-12],
                [self.feedback.bottomAnchor constraintEqualToAnchor:content.bottomAnchor constant:-12]]];
            NSView *tabs=[self sharing];tabs.translatesAutoresizingMaskIntoConstraints=NO;[content addSubview:tabs];
            CGFloat topInset=(self.machine.windowsGuest&&[activeCategory isEqual:kVIMSettingsCategoryFileSharing])?12:16;
            [NSLayoutConstraint activateConstraints:@[[tabs.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:left],
                [tabs.trailingAnchor constraintEqualToAnchor:content.trailingAnchor constant:-12],
                [tabs.topAnchor constraintEqualToAnchor:content.topAnchor constant:topInset],
                [tabs.bottomAnchor constraintEqualToAnchor:(error?self.feedback.topAnchor:content.bottomAnchor) constant:-12]]];
            [content layoutSubtreeIfNeeded];
            return;
        }
        NSBox *box=[NSBox new];box.identifier=@"ConfigurationDetailFrame";box.boxType=NSBoxCustom;box.borderWidth=.5;box.borderColor=NSColor.separatorColor;box.cornerRadius=4;
        if(@available(macOS 26.0,*))box.fillColor=NSColor.controlBackgroundColor;
        else box.fillColor=NSColor.clearColor;
        box.translatesAutoresizingMaskIntoConstraints=NO;[content addSubview:box positioned:NSWindowBelow relativeTo:nil];
        [NSLayoutConstraint activateConstraints:@[[box.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:left],[box.trailingAnchor constraintEqualToAnchor:content.trailingAnchor constant:-12],[box.topAnchor constraintEqualToAnchor:content.topAnchor constant:12],[box.bottomAnchor constraintEqualToAnchor:content.bottomAnchor constant:-12]]];
        left+=20;
    }
    NSScrollView *scroll=[NSScrollView new];scroll.hasVerticalScroller=![self.section isEqual:kVIMSettingsSectionGeneral];scroll.autohidesScrollers=YES;
    scroll.identifier=@"ConfigurationDetail";
    scroll.verticalScrollElasticity=NSScrollElasticityNone;scroll.horizontalScrollElasticity=NSScrollElasticityNone;
    scroll.drawsBackground=NO;scroll.translatesAutoresizingMaskIntoConstraints=NO;[content addSubview:scroll];
    NSView *document=[VIMConfigurationDocument new];document.translatesAutoresizingMaskIntoConstraints=NO;scroll.documentView=document;
    NSView *pane=[self.section isEqual:kVIMSettingsSectionGeneral]?[self general]:([self.section isEqual:kVIMSettingsSectionHardware]?[self hardware]:[self sharing]);
    // A wide footer must not alter a form's leading edge or distribute spare
    // width into its caption column when the CPU backend changes.
    if([pane isKindOfClass:NSStackView.class])for(NSView *view in ((NSStackView *)pane).arrangedSubviews)
        if([view isKindOfClass:NSGridView.class])[view.widthAnchor constraintEqualToAnchor:pane.widthAnchor].active=YES;
    VIMAlignFormBaselines(pane);
    pane.translatesAutoresizingMaskIntoConstraints=NO;[document addSubview:pane];
    // Leave the native text-field focus ring inside the clip view. General's
    // fields fill their form; clipping at that exact edge cuts off the ring.
    CGFloat focusMargin=[self.section isEqual:kVIMSettingsSectionGeneral]?4:0;
    [NSLayoutConstraint activateConstraints:@[[scroll.leadingAnchor constraintEqualToAnchor:content.leadingAnchor constant:left],
        [scroll.trailingAnchor constraintEqualToAnchor:content.trailingAnchor constant:-24],
        [scroll.topAnchor constraintEqualToAnchor:content.topAnchor constant:24],
        [scroll.bottomAnchor constraintEqualToAnchor:self.feedback.topAnchor constant:hasRestore?-46:-12],
        [self.feedback.leadingAnchor constraintEqualToAnchor:scroll.leadingAnchor],
        [self.feedback.trailingAnchor constraintEqualToAnchor:scroll.trailingAnchor],
        [self.feedback.bottomAnchor constraintEqualToAnchor:content.bottomAnchor constant:-16],
        [document.widthAnchor constraintEqualToAnchor:scroll.contentView.widthAnchor],
        [pane.leadingAnchor constraintEqualToAnchor:document.leadingAnchor constant:focusMargin],
        [pane.trailingAnchor constraintEqualToAnchor:document.trailingAnchor constant:-focusMargin],
        [pane.topAnchor constraintEqualToAnchor:document.topAnchor constant:6],
        [pane.bottomAnchor constraintEqualToAnchor:document.bottomAnchor constant:-6]]];
    if(hasRestore) {
        NSButton *restore=[self button:VIMLocalized(@"settings.restore-defaults", @"Restore Defaults") action:@selector(restoreDefaults:)];restore.translatesAutoresizingMaskIntoConstraints=NO;[content addSubview:restore];
        [NSLayoutConstraint activateConstraints:@[[restore.trailingAnchor constraintEqualToAnchor:content.trailingAnchor constant:-32],[restore.bottomAnchor constraintEqualToAnchor:self.feedback.topAnchor constant:-14]]];
    }
    if([self.section isEqual:kVIMSettingsSectionGeneral]) {
        [content layoutSubtreeIfNeeded];
        CGFloat fitting=ceil(pane.fittingSize.height)+12+24+12+ceil(self.feedback.fittingSize.height)+16;
        CGFloat top=NSMaxY(self.window.frame);
        [self.window setContentSize:NSMakeSize(width,fitting)];
        NSRect fitted=self.window.frame;fitted.origin.y=top-NSHeight(fitted);
        [self.window setFrame:fitted display:YES];
    }
    // Resolve the scroll view, grid and fixed-width controls before this pane
    // can be presented. Otherwise the processor popup is first drawn at its
    // intrinsic menu width and shrinks on the next AppKit layout pass.
    [content layoutSubtreeIfNeeded];
}
- (NSArray<NSString *> *)categories {
    if([self.section isEqual:kVIMSettingsSectionGeneral])return @[];
    if(![self.section isEqual:kVIMSettingsSectionHardware])
        return @[kVIMSettingsCategoryFileSharing,kVIMSettingsCategoryRemoteLogin,kVIMSettingsCategoryClipboard];
    NSMutableArray<NSString *> *cats=[NSMutableArray arrayWithArray:@[
        kVIMSettingsCategoryCPUMemory,
        kVIMSettingsCategoryGraphics,
        kVIMSettingsCategoryInput,
        kVIMSettingsCategoryNetwork,
        kVIMSettingsCategorySound,
        kVIMSettingsCategoryHardDisk,
        kVIMSettingsCategoryOptical,
    ]];
    if(VIMGuestSupportsBatteryPassthrough(self.machine.guest))
        [cats addObject:kVIMSettingsCategoryBattery];
    if(self.machine.windowsGuest)
        [cats addObject:kVIMSettingsCategorySecurity];
    return [cats copy];
}
- (NSInteger)numberOfRowsInTableView:(NSTableView *)tableView {
    if(tableView==self.sharedFoldersTable)return (NSInteger)self.sharedFoldersItems.count;
    if(tableView==self.sidebar)return (NSInteger)self.sidebar.categories.count;
    return 0;
}
- (NSView *)tableView:(NSTableView *)tableView viewForTableColumn:(NSTableColumn *)column row:(NSInteger)row {
    (void)column;
    if(tableView==self.sharedFoldersTable) {
        if(row<0||row>=(NSInteger)self.sharedFoldersItems.count)return nil;
        NSDictionary *entry=self.sharedFoldersItems[(NSUInteger)row];
        NSString *name=[entry[@"Name"] isKindOfClass:NSString.class]?entry[@"Name"]:VIMLocalized(@"settings.folder", @"Folder");
        NSString *path=[entry[@"Path"] isKindOfClass:NSString.class]?entry[@"Path"]:@"";
        BOOL ro=[entry[@"ReadOnly"] boolValue];
        BOOL exists=VIMSharedFolderPathExistsAsDirectory(path);

        VIMSharedFolderRowCell *cell=[VIMSharedFolderRowCell new];
        cell.entry=entry;
        cell.missing=!exists;

        NSImage *icon=nil;
        if(exists) {
            icon=[NSWorkspace.sharedWorkspace iconForFile:path].copy;
            icon.size=NSMakeSize(28,28);
        } else {
            icon=[[NSImage imageWithSystemSymbolName:@"exclamationmark.triangle.fill" accessibilityDescription:nil]
                imageWithSymbolConfiguration:[NSImageSymbolConfiguration configurationWithPointSize:18 weight:NSFontWeightMedium]];
        }
        NSImageView *iconView=[NSImageView imageViewWithImage:icon];
        iconView.imageScaling=NSImageScaleProportionallyDown;
        if(!exists)iconView.contentTintColor=NSColor.systemOrangeColor;
        iconView.translatesAutoresizingMaskIntoConstraints=NO;
        cell.folderIconView=iconView;

        NSTextField *nameLabel=[NSTextField labelWithString:name];
        nameLabel.font=[NSFont systemFontOfSize:13 weight:NSFontWeightMedium];
        nameLabel.textColor=exists?NSColor.labelColor:NSColor.secondaryLabelColor;
        nameLabel.lineBreakMode=NSLineBreakByTruncatingTail;
        nameLabel.usesSingleLineMode=YES;
        [nameLabel setContentCompressionResistancePriority:NSLayoutPriorityDefaultLow forOrientation:NSLayoutConstraintOrientationHorizontal];
        cell.nameLabel=nameLabel;

        NSView *topLine=nameLabel;
        if(!exists) {
            NSTextField *missingBadge=[NSTextField labelWithString:VIMLocalized(@"settings.sharing.missing-badge", @"Missing")];
            missingBadge.font=[NSFont systemFontOfSize:10.5 weight:NSFontWeightSemibold];
            missingBadge.textColor=NSColor.systemOrangeColor;
            [missingBadge setContentHuggingPriority:NSLayoutPriorityRequired forOrientation:NSLayoutConstraintOrientationHorizontal];
            [missingBadge setContentCompressionResistancePriority:NSLayoutPriorityRequired forOrientation:NSLayoutConstraintOrientationHorizontal];
            cell.missingBadge=missingBadge;
            NSStackView *nameRow=[NSStackView stackViewWithViews:@[nameLabel,missingBadge]];
            nameRow.spacing=6;nameRow.alignment=NSLayoutAttributeFirstBaseline;
            topLine=nameRow;
        }

        NSTextField *pathLabel=[NSTextField labelWithString:path.stringByAbbreviatingWithTildeInPath];
        pathLabel.font=[NSFont systemFontOfSize:11];
        pathLabel.textColor=NSColor.secondaryLabelColor;
        pathLabel.lineBreakMode=NSLineBreakByTruncatingMiddle;
        pathLabel.usesSingleLineMode=YES;
        [pathLabel setContentCompressionResistancePriority:NSLayoutPriorityDefaultLow forOrientation:NSLayoutConstraintOrientationHorizontal];
        cell.pathLabel=pathLabel;

        NSStackView *textStack=[NSStackView stackViewWithViews:@[topLine,pathLabel]];
        textStack.orientation=NSUserInterfaceLayoutOrientationVertical;
        textStack.alignment=NSLayoutAttributeLeading;
        textStack.spacing=2;
        textStack.translatesAutoresizingMaskIntoConstraints=NO;

        NSPopUpButton *accessPopup=[NSPopUpButton new];
        accessPopup.controlSize=NSControlSizeSmall;
        accessPopup.font=[NSFont systemFontOfSize:11.5];
        accessPopup.accessibilityLabel=VIMLocalized(@"settings.sharing.access-label", @"Folder access permission");
        [accessPopup addItemWithTitle:VIMLocalized(@"settings.sharing.access-read-write", @"Read & Write")];
        accessPopup.lastItem.tag=0;
        [accessPopup addItemWithTitle:VIMLocalized(@"settings.sharing.access-read-only", @"Read-Only")];
        accessPopup.lastItem.tag=1;
        NSArray *liveFolders=[VIMSession runningVMwareToolsForMachine:self.machine].sharedFolders;
        if([VIMSession readOnlyStateForFolder:entry liveFolders:liveFolders]==NSControlStateValueMixed) {
            [accessPopup addItemWithTitle:[NSString stringWithFormat:VIMLocalized(@"session.folder-access-mismatch", @"%@ (access differs)"),ro?accessPopup.itemTitles[1]:accessPopup.itemTitles[0]]];
            accessPopup.lastItem.tag=2;
            [accessPopup selectItemWithTag:2];
        } else [accessPopup selectItemWithTag:ro?1:0];
        // AppKit replaces the popup cell's represented object on selection.
        for(NSMenuItem *item in accessPopup.itemArray)item.representedObject=entry;
        accessPopup.target=self;accessPopup.action=@selector(sharedFolderAccessChanged:);
        accessPopup.translatesAutoresizingMaskIntoConstraints=NO;
        [accessPopup setContentHuggingPriority:NSLayoutPriorityRequired forOrientation:NSLayoutConstraintOrientationHorizontal];
        [accessPopup setContentCompressionResistancePriority:NSLayoutPriorityRequired forOrientation:NSLayoutConstraintOrientationHorizontal];
        cell.accessPopup=accessPopup;

        [cell addSubview:iconView];
        [cell addSubview:textStack];
        [cell addSubview:accessPopup];
        [NSLayoutConstraint activateConstraints:@[
            [iconView.leadingAnchor constraintEqualToAnchor:cell.leadingAnchor constant:6],
            [iconView.centerYAnchor constraintEqualToAnchor:cell.centerYAnchor],
            [iconView.widthAnchor constraintEqualToConstant:28],
            [iconView.heightAnchor constraintEqualToConstant:28],
            [textStack.leadingAnchor constraintEqualToAnchor:iconView.trailingAnchor constant:10],
            [textStack.trailingAnchor constraintLessThanOrEqualToAnchor:accessPopup.leadingAnchor constant:-10],
            [textStack.centerYAnchor constraintEqualToAnchor:cell.centerYAnchor],
            [pathLabel.widthAnchor constraintLessThanOrEqualToAnchor:textStack.widthAnchor],
            [accessPopup.trailingAnchor constraintEqualToAnchor:cell.trailingAnchor constant:-6],
            [accessPopup.centerYAnchor constraintEqualToAnchor:cell.centerYAnchor],
            [accessPopup.widthAnchor constraintGreaterThanOrEqualToConstant:100]
        ]];
        cell.textField=nameLabel;
        cell.toolTip=exists?path:[NSString stringWithFormat:VIMLocalized(@"settings.sharing.missing-tooltip", @"Folder not found on this Mac (%@). It may have been moved, renamed, or disconnected."),path];
        return cell;
    }
    if(tableView!=self.sidebar)return nil;
    NSArray *categories=self.sidebar.categories;
    if(row<0||row>=(NSInteger)categories.count)return nil;
    NSTableCellView *cell=[NSTableCellView new];NSString *title=categories[row];
    NSString *symbol=@{kVIMSettingsCategoryCPUMemory:@"cpu",kVIMSettingsCategoryGraphics:@"display",kVIMSettingsCategorySound:@"speaker.wave.2",kVIMSettingsCategoryNetwork:@"network",kVIMSettingsCategoryHardDisk:@"internaldrive",kVIMSettingsCategoryInput:@"keyboard",kVIMSettingsCategoryFileSharing:@"folder",kVIMSettingsCategoryRemoteLogin:@"terminal",kVIMSettingsCategoryOptical:@"opticaldisc",kVIMSettingsCategoryBattery:@"battery.100",kVIMSettingsCategorySecurity:@"lock.shield",kVIMSettingsCategoryClipboard:@"doc.on.clipboard"}[title];
    NSColor *color=@{kVIMSettingsCategoryCPUMemory:NSColor.systemBlueColor,kVIMSettingsCategoryGraphics:NSColor.systemIndigoColor,
        kVIMSettingsCategorySound:NSColor.systemPinkColor,kVIMSettingsCategoryNetwork:NSColor.systemBlueColor,
        kVIMSettingsCategoryHardDisk:NSColor.systemGrayColor,kVIMSettingsCategoryInput:NSColor.darkGrayColor,
        kVIMSettingsCategoryFileSharing:NSColor.systemBlueColor,kVIMSettingsCategoryRemoteLogin:NSColor.darkGrayColor,kVIMSettingsCategoryClipboard:NSColor.systemOrangeColor,
        kVIMSettingsCategoryOptical:NSColor.systemTealColor,kVIMSettingsCategoryBattery:NSColor.systemGreenColor,kVIMSettingsCategorySecurity:NSColor.systemBlueColor}[title]?:NSColor.systemBlueColor;
    NSView *icon=[[VIMSettingsIcon alloc] initWithSymbol:symbol color:color glyphSize:[title isEqual:kVIMSettingsCategoryClipboard]?16:20];
    NSString *displayTitle=[title isEqual:kVIMSettingsCategorySecurity]?VIMLocalized(@"category.security", @"Security"):VIMLocalizedLabel(title);
    NSTextField *label=[NSTextField labelWithString:displayTitle];label.font=[NSFont systemFontOfSize:13];
    icon.translatesAutoresizingMaskIntoConstraints=NO;label.translatesAutoresizingMaskIntoConstraints=NO;[cell addSubview:icon];[cell addSubview:label];
    [NSLayoutConstraint activateConstraints:@[[icon.leadingAnchor constraintEqualToAnchor:cell.leadingAnchor constant:8],[icon.centerYAnchor constraintEqualToAnchor:cell.centerYAnchor],[icon.widthAnchor constraintEqualToConstant:32],[icon.heightAnchor constraintEqualToConstant:32],
        [label.leadingAnchor constraintEqualToAnchor:icon.trailingAnchor constant:8],[label.centerYAnchor constraintEqualToAnchor:cell.centerYAnchor],[label.trailingAnchor constraintLessThanOrEqualToAnchor:cell.trailingAnchor constant:-8]]];
    cell.textField=label;return cell;
}
- (void)tableViewSelectionDidChange:(NSNotification *)notification {
    NSTableView *table=notification.object;
    if(table==self.sharedFoldersTable) {
        [self updateSharedFoldersChrome];
        return;
    }
    if(table!=self.sidebar||table.selectedRow<0||(NSUInteger)table.selectedRow>=self.sidebar.categories.count)return;
    NSString *chosenCategory=self.sidebar.categories[(NSUInteger)table.selectedRow];
    NSString *currentCategory=[self resolvedCategory];
    if([chosenCategory isEqual:currentCategory])return;
    [self.window makeFirstResponder:nil];
    if(self.invalidField) {
        NSUInteger currentRow=[self.sidebar.categories indexOfObject:currentCategory];
        if(currentRow!=NSNotFound)[table selectRowIndexes:[NSIndexSet indexSetWithIndex:currentRow] byExtendingSelection:NO];
        return;
    }
    self.selectedCategory=chosenCategory;[self render];
}
- (NSDragOperation)tableView:(NSTableView *)tableView validateDrop:(id<NSDraggingInfo>)info proposedRow:(NSInteger)row proposedDropOperation:(NSTableViewDropOperation)dropOperation {
    (void)row;(void)dropOperation;
    if(tableView!=self.sharedFoldersTable)return NSDragOperationNone;
    NSArray<NSURL *> *dirs=VIMExtractSharedFolderURLsFromPasteboard(info.draggingPasteboard);
    if(!dirs.count)return NSDragOperationNone;
    [tableView setDropRow:-1 dropOperation:NSTableViewDropOn];
    return NSDragOperationCopy;
}
- (BOOL)tableView:(NSTableView *)tableView acceptDrop:(id<NSDraggingInfo>)info row:(NSInteger)row dropOperation:(NSTableViewDropOperation)dropOperation {
    (void)row;(void)dropOperation;
    if(tableView!=self.sharedFoldersTable)return NO;
    NSArray<NSURL *> *dirs=VIMExtractSharedFolderURLsFromPasteboard(info.draggingPasteboard);
    if(!dirs.count)return NO;
    [self addSharedFolderURLs:dirs];
    return YES;
}
- (void)controlTextDidBeginEditing:(NSNotification *)notification {
    NSTextField *field=notification.object;
    field.cell.representedObject=field.stringValue;
}
- (void)restoreField:(NSTextField *)field key:(NSString *)key error:(NSError *)error {
    if(error.userInfo[@"RetryMachine"]) {
        self.feedback.stringValue=@"";
        VIMPresentError(error,self.window);
        return;
    }
    // A rejected write is different from an incomplete number being typed.
    // Keep a readable earlier pending value even if we cannot reacquire the lock.
    NSError *readFailure=nil;
    NSDictionary *values=[self.machine editableConfigurationWithError:&readFailure];
    NSString *value=[key isEqual:@"Name"]?(self.machine.pendingName?:self.machine.name):[values[key] stringValue];
    if(readFailure&&![readFailure.userInfo[@"Reason"] isEqual:@"Blocked"])
        value=field.cell.representedObject?:value;
    field.stringValue=value?:@"";
    self.feedback.stringValue=error.localizedDescription;
}
- (void)controlTextDidEndEditing:(NSNotification *)notification {
    NSTextField *field=notification.object;NSError *error=nil;NSString *key=field.identifier;
    self.invalidField=NO;
    if([key isEqual:@"GuestUsername"]) {
        NSString *value=field.stringValue;
        NSCharacterSet *allowed=[NSCharacterSet characterSetWithCharactersInString:@"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"];
        if([value rangeOfCharacterFromSet:allowed.invertedSet].location!=NSNotFound){self.feedback.stringValue=VIMLocalized(@"settings.use-the-guest-account-s-short-name-letters-numbers-dots", @"Use the guest account’s short name (letters, numbers, dots, hyphens or underscores).");self.invalidField=YES;return;}
        if([value isEqual:self.guestUsername]){self.feedback.stringValue=@"";return;}
        self.guestUsername=value;[NSUserDefaults.standardUserDefaults setObject:value forKey:[@"VIMGuestUsername-" stringByAppendingString:self.machine.URL.path]];
        dispatch_async(dispatch_get_main_queue(),^{[self render];});return;
    }
    if([key isEqual:@"Name"]) {
        if([field.stringValue isEqual:self.machine.pendingName?:self.machine.name]){self.feedback.stringValue=@"";return;}
        if(![self.machine rename:field.stringValue error:&error])[self restoreField:field key:key error:error];
        else {self.feedback.stringValue=@"";self.window.title=[NSString stringWithFormat:@"“%@” Configuration",self.machine.pendingName?:self.machine.name];if(self.completion)self.completion();}
        return;
    }
    NSScanner *scanner=[NSScanner scannerWithString:field.stringValue];long long value=0;
    BOOL port=[key hasSuffix:@"Port"];
    BOOL megabytes=[key isEqual:@"MemoryMiB"];
#if defined(__arm64__)
    BOOL appleSilicon=YES;
#else
    BOOL appleSilicon=NO;
#endif
    NSError *readFailure=nil;
    NSDictionary *current=[self.machine editableConfigurationWithError:&readFailure];
    NSUInteger maxCores=VIMMaximumProcessorCount(current,appleSilicon);
    NSUInteger maxMemoryMiB=VIMMaximumMemoryMiB(current,appleSilicon);
    long long minMemoryMiB=VIMIsXPWindowsGuest(self.machine.guest)?512:1024;
    if(![scanner scanLongLong:&value]||!scanner.isAtEnd||value<(port?1024:(megabytes?minMemoryMiB:1))||value>(port?65535:(megabytes?(long long)maxMemoryMiB:([key isEqual:@"CPUCount"]?(long long)maxCores:1024)))) {
        self.feedback.stringValue=port?VIMLocalized(@"settings.enter-a-local-port-from-1024-65535", @"Enter a local port from 1024–65535."):[NSString stringWithFormat:VIMLocalized(@"settings.use-up-to-lu-processors-or-llu-mb-of-memory", @"Use up to %lu processors or %llu MB of memory."),(unsigned long)maxCores,(unsigned long long)maxMemoryMiB];self.invalidField=YES;return;
    }
    if([key isEqual:@"MemoryGiB"]){key=@"MemoryMiB";value*=1024;}
    if(!readFailure&&[current[key] longLongValue]==value){self.feedback.stringValue=@"";return;}
    if(![self.machine saveSettings:@{key:@(value)} error:&error])[self restoreField:field key:key error:error];
    else {
        self.feedback.stringValue=@"";
        if([key isEqual:@"MemoryMiB"]) {
            self.memorySlider.doubleValue=VIMMemorySliderPositionForMiB((NSUInteger)value,maxMemoryMiB);
            self.memoryStepper.integerValue=(NSInteger)value;
        }
        if(port)dispatch_async(dispatch_get_main_queue(),^{[self render];});
    }
}
- (void)saveToggle:(NSButton *)sender {
    NSString *key=sender.identifier;
    BOOL val=sender.state==NSControlStateValueOn;
    if(VIMIsSharingPreference(key,self.machine.windowsGuest)) {
        NSError *error=nil;
        if(![VIMSession saveSharingEdit:VIMSharingPreferenceEdit(key,@(val)) forMachine:self.machine error:&error]) {
            if(!error.userInfo[@"RetryMachine"])[self restoreToggle:sender afterRequest:val];
            VIMPresentError(error,self.window);
        }
        return;
    }
    NSMutableDictionary *settings=[NSMutableDictionary dictionaryWithObject:@(val) forKey:key];
    if(self.machine.windowsGuest&&[sender.identifier isEqual:@"RetinaEnabled"]) {
        settings[@"DisplayMode"]=val?@"space":@"scaled";
    }
    if(![self includeMissingForwardPort:settings]){[self restoreToggle:sender afterRequest:val];return;}
    VIMSettingsResult *result=[self.machine saveSettingsWithResult:settings];
    if(result.error) {
        if(result.state==VIMSettingsRejected||result.state==VIMSettingsSuperseded) {
            [self restoreToggle:sender afterRequest:val];
            self.feedback.stringValue=result.error.localizedDescription;
            return;
        }
        VIMPresentError(result.error,self.window);
    }
    if(self.machine.windowsGuest&&([sender.identifier isEqual:@"RetinaEnabled"]||[sender.identifier isEqual:@"AutoDisplayScalingEnabled"]))
        [VIMSession windowsDisplayPreferencesChangedForMachine:self.machine];
    if([sender.identifier isEqual:@"SSHEnabled"]||[sender.identifier isEqual:@"FileSharingEnabled"])[self render];
}
- (void)restoreToggle:(NSButton *)sender afterRequest:(BOOL)requested {
    NSError *failure=nil;
    NSDictionary *current=[self.machine editableConfigurationWithError:&failure];
    // If the lock is still held, the launch configuration may be stale.
    // Restore the pre-click value until the next successful refresh.
    BOOL unavailable=failure&&![failure.userInfo[@"Reason"] isEqual:@"Blocked"];
    sender.state=unavailable?!requested:[self toggleValue:sender.identifier configuration:current];
}
- (void)adaptiveRefreshChanged:(NSButton *)sender {
    if([self commitSettings:@{@"DisplayAdaptiveRefresh":@(sender.state==NSControlStateValueOn)}])
        [VIMSession displayRefreshPreferencesChangedForMachine:self.machine];
}
- (void)rawMouseChanged:(NSButton *)sender {
    if([self commitSettings:@{@"RelativeMouseRawInput":@(sender.state==NSControlStateValueOn)}])
        [VIMSession inputPreferencesChangedForMachine:self.machine];
}
- (void)windowsGPUChanged:(NSPopUpButton *)sender {
    NSArray *values=@[@"vmware-svga",@"virtio-gpu",@"vga"];
    NSInteger idx=sender.indexOfSelectedItem;
    if(idx<0||idx>=(NSInteger)values.count)return;
    [self commitSettings:@{@"WindowsGPU":values[idx]}];
}
- (void)virtioDXBackendChanged:(NSPopUpButton *)sender {
    NSArray *values=@[@"auto",@"dxmt",@"d3dmetal"];
    NSInteger idx=sender.indexOfSelectedItem;
    if(idx<0||idx>=(NSInteger)values.count)return;
    [self commitSettings:@{@"VirtIOGPUBackend":values[idx]}];
}
- (void)windowsVRAMChanged:(NSPopUpButton *)sender {
    id vram=sender.selectedItem.representedObject;
    if(![vram isKindOfClass:NSNumber.class])return;
    NSUInteger mib=[vram unsignedIntegerValue];
    if(mib!=2048&&mib!=4096&&mib!=8192)return;
    [self commitSettings:@{@"WindowsVRAMMiB":@(mib)}];
}
- (void)dseCompatChanged:(NSPopUpButton *)sender {
    NSArray *values=@[@"off",@"whitelist",@"permissive"];
    NSInteger idx=sender.indexOfSelectedItem;
    if(idx<0||idx>=(NSInteger)values.count)return;
    [self commitSettings:@{@"DriverSignatureCompat":values[idx]}];
}
- (BOOL)commitSettings:(NSDictionary *)settings {
    VIMSettingsResult *result=[self.machine saveSettingsWithResult:settings];
    BOOL accepted=result.state!=VIMSettingsRejected&&result.state!=VIMSettingsSuperseded;
    if(!accepted&&![self.window.firstResponder isKindOfClass:NSTextView.class])[self render];
    if(result.error)VIMPresentError(result.error,self.window);
    return accepted;
}
- (void)windowsFirmwareChanged:(NSPopUpButton *)sender {
    NSUInteger i=(NSUInteger)sender.indexOfSelectedItem;
    if(i<VIMWindowsFirmwareModes().count&&![VIMSession isRunningMachine:self.machine]&&![VIMDiskMaintenance hasActiveOperation])
        [self commitSettings:@{@"WindowsFirmware":VIMWindowsFirmwareModes()[i]}];
    [self render];
}
- (void)diskBusChanged:(NSPopUpButton *)sender {
    NSString *bus=sender.selectedItem.representedObject;
    if([bus isKindOfClass:NSString.class]&&[self commitSettings:@{@"DiskBus":bus}])[self render];
}
- (void)processorsChanged:(NSPopUpButton *)sender {[self commitSettings:@{@"CPUCount":@(sender.indexOfSelectedItem+1)}];}
- (void)cpuBackendChanged:(NSPopUpButton *)sender {
#if defined(__arm64__)
    NSString *backend=sender.indexOfSelectedItem==0?@"hybrid":@"tcg";
    NSMutableDictionary *update=[NSMutableDictionary dictionaryWithObject:backend forKey:@"CPUBackend"];
    if([backend isEqual:@"hybrid"]) {
        NSDictionary *c=self.machine.editableConfiguration;
        NSMutableDictionary *merged=[c mutableCopy]?:[NSMutableDictionary dictionary];
        merged[@"CPUBackend"]=backend;
        NSUInteger maxCores=VIMMaximumProcessorCount(merged,YES);
        NSUInteger maxMemoryMiB=VIMMaximumMemoryMiB(merged,YES);
        if([c[@"CPUCount"] unsignedIntegerValue]>maxCores)update[@"CPUCount"]=@(maxCores);
        if([c[@"MemoryMiB"] unsignedIntegerValue]>maxMemoryMiB)update[@"MemoryMiB"]=@(maxMemoryMiB);
    }
    if([self commitSettings:update])[self render];
#else
    // Intel has one backend; choosing it must not replace an ARM-side preference.
    (void)sender;
#endif
}
- (void)x87ModeChanged:(NSPopUpButton *)sender {
#if defined(__arm64__)
    NSArray *modes=@[@"accurate",@"balanced",@"fast"];
    NSInteger index=sender.indexOfSelectedItem;
    if(index<0||index>=(NSInteger)modes.count)return;
    if([self commitSettings:@{@"X87Mode":modes[index]}])[self render];
#else
    (void)sender;
#endif
}
- (void)inputPreferenceChanged:(NSPopUpButton *)sender {
    NSArray *values;
    if([sender.identifier isEqual:@"MouseRegionAccommodation"])values=@[@"automatic",@"on",@"off"];
    else if([sender.identifier isEqual:@"WindowsKeyboardMapping"])values=@[@"default",@"swap",@"command-to-control"];
    else values=@[@"control-option",@"command-option"];
    NSInteger index=sender.indexOfSelectedItem;
    if(index<0||index>=(NSInteger)values.count)return;
    if([self commitSettings:@{sender.identifier:values[index]}])
        [VIMSession inputPreferencesChangedForMachine:self.machine];
}
- (void)memoryStepped:(NSStepper *)sender {
#if defined(__arm64__)
    BOOL appleSilicon=YES;
#else
    BOOL appleSilicon=NO;
#endif
    NSUInteger maxMemoryMiB=VIMMaximumMemoryMiB(self.machine.editableConfiguration,appleSilicon);
    self.memoryValue.integerValue=sender.integerValue;
    self.memorySlider.doubleValue=VIMMemorySliderPositionForMiB((NSUInteger)MAX(1024,sender.integerValue),maxMemoryMiB);
    [self commitSettings:@{@"MemoryMiB":@(sender.integerValue)}];
}
- (void)memorySlid:(NSSlider *)sender {
#if defined(__arm64__)
    BOOL appleSilicon=YES;
#else
    BOOL appleSilicon=NO;
#endif
    NSUInteger maxMemoryMiB=VIMMaximumMemoryMiB(self.machine.editableConfiguration,appleSilicon);
    double snappedPos=sender.doubleValue;
    NSUInteger mib=VIMMemoryMiBForLogSlider(sender.doubleValue,maxMemoryMiB,&snappedPos);
    if(fabs(snappedPos-sender.doubleValue)>1e-6)sender.doubleValue=snappedPos;
    self.memoryValue.integerValue=(NSInteger)mib;
    self.memoryStepper.integerValue=(NSInteger)mib;
    NSEvent *event=NSApp.currentEvent;
    if(event.type==NSEventTypeLeftMouseDown||event.type==NSEventTypeLeftMouseDragged)return;
    [self commitSettings:@{@"MemoryMiB":@(mib)}];
}
- (void)retinaChanged:(NSButton *)sender {
    NSArray *modes=@[@"space",@"retina",@"scaled"];
    if(sender.tag<0||sender.tag>=(NSInteger)modes.count)return;
    NSString *mode=modes[sender.tag];
    if([self commitSettings:@{@"DisplayMode":mode,@"RetinaEnabled":@(sender.tag!=2)}]) {
        if(self.machine.windowsGuest)
            [VIMSession dynamicResolutionPreferencesChangedForMachine:self.machine];
    }
}
- (void)windowsRetinaChanged:(NSButton *)sender {
    BOOL enabled=sender.state==NSControlStateValueOn;
    NSMutableDictionary *update=[@{@"RetinaEnabled":@(enabled),@"DisplayMode":enabled?@"space":@"scaled"} mutableCopy];
    if(enabled) {
        update[@"AutoDisplayScalingEnabled"]=@YES;
    }
    if([self commitSettings:update]) {
        [VIMSession displayScalingPreferencesChangedForMachine:self.machine];
        [VIMSession windowsDisplayPreferencesChangedForMachine:self.machine];
        [self render];
    }
}
- (void)autoDisplayScalingChanged:(NSButton *)sender {
    if([self commitSettings:@{@"AutoDisplayScalingEnabled":@(sender.state==NSControlStateValueOn)}])
        [VIMSession windowsDisplayPreferencesChangedForMachine:self.machine];
}
- (void)applyModernHTTPSNow:(NSButton *)sender {
    sender.enabled=NO;
    __weak typeof(self) weakSelf=self;
    [VIMSession applyModernHTTPSForMachine:self.machine window:self.window completion:^(BOOL ok,NSString *message){
        VIMConfigurationWindow *strongSelf=weakSelf;
        if(!strongSelf)return;
        [strongSelf render];
        if(!ok&&message.length)strongSelf.feedback.stringValue=message;
    }];
}
- (void)restartGuestForModernHTTPS:(NSButton *)sender {
    sender.enabled=NO;
    [VIMSession restartGuestForMachine:self.machine];
    __weak typeof(self) weakSelf=self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,(int64_t)(1.5*NSEC_PER_SEC)),dispatch_get_main_queue(),^{
        [weakSelf render];
    });
}
- (void)installGuestToolsAction:(id)sender {
    (void)sender;
    [VIMSession installGuestToolsForMachine:self.machine window:self.window];
}
- (void)openNetworkSettings:(id)sender {
    (void)sender;
    [self saveDescription];
    [self.window makeFirstResponder:nil];
    if(self.invalidField)return;
    self.section=kVIMSettingsSectionHardware;
    self.window.toolbar.selectedItemIdentifier=kVIMSettingsSectionHardware;
    self.selectedCategory=kVIMSettingsCategoryNetwork;
    [self render];
}
- (void)openGLRendererChanged:(NSPopUpButton *)sender {
    if([self commitSettings:@{@"PassthroughOpenGLEnabled":@(sender.indexOfSelectedItem==0)}])[self render];
}
- (void)scalingFilterChanged:(NSPopUpButton *)sender {
    NSString *filter=[sender.selectedItem.representedObject isKindOfClass:NSString.class]?sender.selectedItem.representedObject:@"auto";
    if([self commitSettings:@{@"DisplayScalingFilter":filter}]) {
        [VIMSession displayScalingPreferencesChangedForMachine:self.machine];
        [self render];
    }
}
- (void)metalFXSharpnessSlid:(NSSlider *)sender {
    NSInteger pct=(NSInteger)llround(sender.doubleValue);
    pct=MAX(0,MIN(100,pct));
    self.metalFXSharpnessValue.stringValue=[NSString stringWithFormat:VIMLocalized(@"settings.metalfx-sharpness.percent", @"%ld%%"),(long)pct];
    [VIMSession previewMetalFXSharpness:pct forMachine:self.machine];
    NSEvent *event=NSApp.currentEvent;
    if(event.type==NSEventTypeLeftMouseDown||event.type==NSEventTypeLeftMouseDragged)return;
    if([self commitSettings:@{@"DisplayMetalFXSharpness":@(pct)}])
        [VIMSession displayScalingPreferencesChangedForMachine:self.machine];
}
- (void)fsrSharpnessSlid:(NSSlider *)sender {
    NSInteger pct=(NSInteger)llround(sender.doubleValue);
    pct=MAX(0,MIN(100,pct));
    self.fsrSharpnessValue.stringValue=[NSString stringWithFormat:VIMLocalized(@"settings.metalfx-sharpness.percent", @"%ld%%"),(long)pct];
    [VIMSession previewFSRSharpness:pct forMachine:self.machine];
    NSEvent *event=NSApp.currentEvent;
    if(event.type==NSEventTypeLeftMouseDown||event.type==NSEventTypeLeftMouseDragged)return;
    if([self commitSettings:@{@"DisplayFSRSharpness":@(pct)}])
        [VIMSession displayScalingPreferencesChangedForMachine:self.machine];
}
- (void)refreshRateChanged:(NSPopUpButton *)sender {
    NSString *rate=sender.selectedItem.representedObject;
    if(![rate isKindOfClass:NSString.class])return;
    if([self commitSettings:@{@"DisplayRefreshRate":rate}])
        [VIMSession displayRefreshPreferencesChangedForMachine:self.machine];
}
- (void)windowsTPMChanged:(NSButton *)sender {
    if([VIMSession isRunningMachine:self.machine]) {
        self.feedback.stringValue=VIMLocalized(@"settings.security.tpm-stop-before-change", @"Shut down this virtual machine before changing the virtual TPM setting.");
        [self render];
        return;
    }
    if([self commitSettings:@{@"TPMEnabled":@(sender.state==NSControlStateValueOn)}]) {
        [self render];
    }
}
- (void)resetTPMStateAction:(id)sender {
    (void)sender;
    if([VIMSession isRunningMachine:self.machine]) {
        self.feedback.stringValue=VIMLocalized(@"settings.security.reset-tpm.stop-first", @"Shut down this virtual machine before resetting its virtual TPM.");
        return;
    }
    NSAlert *alert=[NSAlert new];
    alert.alertStyle=NSAlertStyleWarning;
    alert.messageText=VIMLocalized(@"settings.security.reset-tpm.confirm-title", @"Reset virtual TPM 2.0?");
    alert.informativeText=[NSString stringWithFormat:VIMLocalized(@"settings.security.reset-tpm.confirm-detail", @"Resetting the virtual TPM for “%@” permanently erases stored TPM keys and Windows Hello credentials.\n\nIf BitLocker is enabled inside Windows, you will need your BitLocker recovery key to unlock the drive."),self.machine.name];
    NSButton *confirm=[alert addButtonWithTitle:VIMLocalized(@"settings.security.reset-tpm.confirm-action", @"Reset TPM")];
    confirm.hasDestructiveAction=YES;
    [alert addButtonWithTitle:VIMLocalized(@"common.cancel", @"Cancel")];
    __weak typeof(self) weakSelf=self;
    VIMPresentAlert(alert,self.window,^(NSModalResponse response){
        if(response!=NSAlertFirstButtonReturn)return;
        NSError *resetError=nil;
        if(![weakSelf.machine resetTPMState:&resetError]) {
            VIMPresentError(resetError?:[NSError errorWithDomain:@"VirtualIntelMac.Security" code:1 userInfo:@{NSLocalizedDescriptionKey:VIMLocalized(@"settings.security.reset-tpm.failed", @"Could not reset the virtual TPM state.")}],weakSelf.window);
        }
        [weakSelf render];
    });
}
- (void)sharedFolderBackendChanged:(NSPopUpButton *)sender {
    NSString *backend=sender.selectedItem.representedObject;
    if(![backend isKindOfClass:NSString.class])return;
    [self commitSettings:@{@"SharedFolderBackend":backend}];
}
- (void)openD3DMetalSetup:(id)sender {
    (void)sender;
    __weak typeof(self) weakSelf=self;
    [VIMD3DMetalSetupWindow showFromWindow:self.window completion:^{
        [weakSelf render];
    }];
}
- (void)restoreDefaults:(id)sender {
    (void)sender;
    NSString *category=[self resolvedCategory];
    if([category isEqual:kVIMSettingsCategoryNetwork]) {
        if(![self commitSettings:@{@"MACAddress":@"",@"BridgeInterface":@""}])return;
        [VIMSession changeNetworkMode:@"shared" connected:YES machine:self.machine window:self.window completion:^(NSError *error){
            if(error)VIMPresentError(error,self.window);
            [self render];
        }];
        return;
    }
    NSDictionary *editable=self.machine.editableConfiguration;
    BOOL retina=VIMGuestSupportsRetinaDisplay(editable);
    BOOL winRetina=self.machine.windowsGuest?VIMWindowsDefaultRetinaEnabled(self.machine.guest,editable):NO;
    BOOL winAutoScale=self.machine.windowsGuest?VIMWindowsDefaultAutoDisplayScalingEnabled(self.machine.guest,editable):NO;
    NSUInteger defaultVRAM=self.machine.windowsGuest?VIMWindowsDefaultVRAMMiBForHostMemory(self.machine.guest,editable,VIMWindowsHostPhysicalMemoryMiB()):2048;
    NSDictionary *displayDefaults=self.machine.windowsGuest?
        @{@"DisplayMode":winRetina?@"space":@"scaled",@"RetinaEnabled":@(winRetina),@"AutoDisplayScalingEnabled":@(winAutoScale),@"DisplayScalingFilter":@"auto",@"DisplayMetalFXSharpness":@40,@"DisplayFSRSharpness":@50,@"DisplayRefreshRate":VIMDefaultDisplayRefreshRate(editable),@"DynamicResolutionEnabled":@YES,@"WindowsGPU":@"vmware-svga",@"VirtIOGPUBackend":@"auto",@"DisplayAdaptiveRefresh":@NO,@"WindowsVRAMMiB":@(defaultVRAM)}:
        @{@"DisplayMode":retina?@"retina":@"scaled",@"RetinaEnabled":@(retina),@"DisplayScalingFilter":@"auto",@"DisplayMetalFXSharpness":@40,@"DisplayFSRSharpness":@50};
    NSDictionary *inputDefaults=self.machine.windowsGuest?
        @{@"MouseRegionAccommodation":@"automatic",@"InputReleaseShortcut":@"control-option",@"WindowsKeyboardMapping":@"default",@"RelativeMouseRawInput":@YES}:
        @{@"MouseRegionAccommodation":@"automatic",@"InputReleaseShortcut":@"control-option",@"RelativeMouseRawInput":@YES};
    NSUInteger hostCores=NSProcessInfo.processInfo.processorCount;
    NSUInteger hostHalfMiB=MAX((NSUInteger)2048,(NSUInteger)((NSProcessInfo.processInfo.physicalMemory/(1024ULL*1024ULL))/2ULL));
    NSUInteger defaultWinCPU=self.machine.windowsGuest?MIN(VIMWindowsDefaultCPUCount(self.machine.guest,editable),hostCores):MIN((NSUInteger)4,hostCores);
    NSUInteger defaultWinMem=self.machine.windowsGuest?VIMWindowsEffectiveMemoryMiB(self.machine.guest,editable,0,hostHalfMiB):4096;
    NSDictionary *cpuDefaults=@{@"CPUCount":@(defaultWinCPU),@"MemoryMiB":@(defaultWinMem),@"CPUBackend":@"hybrid",@"X87Mode":@"balanced"};
    NSDictionary *settings=nil;
    if([category isEqual:kVIMSettingsCategoryCPUMemory])settings=cpuDefaults;
    else if([category isEqual:kVIMSettingsCategoryGraphics])settings=displayDefaults;
    else if([category isEqual:kVIMSettingsCategoryInput])settings=inputDefaults;
    else if([category isEqual:kVIMSettingsCategoryBattery])settings=@{@"PassPowerStatus":@YES};
    else if([category isEqual:kVIMSettingsCategorySound])settings=@{@"AudioEnabled":@YES,@"AudioInputDevice":@"default",@"AudioOutputDevice":@"default"};
    if(!settings)return;
    if([self commitSettings:settings]) {
        if([category isEqual:kVIMSettingsCategoryGraphics]) {
            [VIMSession displayScalingPreferencesChangedForMachine:self.machine];
            if(self.machine.windowsGuest) {
                [VIMSession displayRefreshPreferencesChangedForMachine:self.machine];
                [VIMSession dynamicResolutionPreferencesChangedForMachine:self.machine];
                [VIMSession windowsDisplayPreferencesChangedForMachine:self.machine];
            }
        } else if([category isEqual:kVIMSettingsCategoryInput]) {
            [VIMSession inputPreferencesChangedForMachine:self.machine];
        }
        [self render];
    }
}
- (void)showSharingSection:(id)sender {NSToolbarItem *item=[[NSToolbarItem alloc] initWithItemIdentifier:@"Options"];[self selectSection:item];}
- (void)textDidChange:(NSNotification *)notification {
    if(notification.object!=self.descriptionEditor)return;
    [self.descriptionTimer invalidate];__weak typeof(self) weakSelf=self;
    self.descriptionTimer=[NSTimer scheduledTimerWithTimeInterval:.5 repeats:NO block:^(NSTimer *timer){[weakSelf saveDescription];}];
}
- (void)saveDescription {
    [self.descriptionTimer invalidate];self.descriptionTimer=nil;
    if(self.descriptionEditor&&![self.descriptionEditor.string isEqual:self.machine.editableConfiguration[@"Description"]?:@""])[self commitSettings:@{@"Description":self.descriptionEditor.string}];
}
- (BOOL)windowShouldClose:(NSWindow *)sender {if(self.maintenanceWindow)return NO;[sender makeFirstResponder:nil];[self saveDescription];return !self.invalidField;}
- (void)reveal:(id)sender {[NSWorkspace.sharedWorkspace activateFileViewerSelectingURLs:@[self.machine.URL]];}
- (void)chooseDisc:(id)sender {[VIMSession chooseOpticalMediaForMachine:self.machine window:self.window];}
- (void)ejectDisc:(id)sender {[VIMSession ejectOpticalMediaForMachine:self.machine window:self.window];}
- (void)installVMwareTools:(id)sender {[VIMSession installVMwareToolsForMachine:self.machine window:self.window];}
- (void)installVirtIOGPUDrivers:(id)sender {[VIMSession installVirtIOGPUDriversForMachine:self.machine window:self.window];}
- (void)copyConnection:(NSButton *)sender {[NSPasteboard.generalPasteboard clearContents];[NSPasteboard.generalPasteboard setString:sender.identifier forType:NSPasteboardTypeString];}
- (void)openConnection:(NSButton *)sender {
    if([[self resolvedCategory] isEqual:kVIMSettingsCategoryRemoteLogin]&&self.machine.preMetalGuest){
        // Terminal's native profile document opens the interactive connection
        // without AppleEvents permission or global ssh_config edits. There is
        // no credential or generated shell script in this document.
        NSURL *directory=[[NSFileManager.defaultManager URLsForDirectory:NSCachesDirectory inDomains:NSUserDomainMask].firstObject URLByAppendingPathComponent:@"com.mac.virtualintelmac/Connections" isDirectory:YES];
        NSURL *profile=[directory URLByAppendingPathComponent:[self.machine.configuration[@"Identifier"] stringByAppendingPathExtension:@"terminal"]];NSError *failure=nil;
        NSDictionary *settings=@{@"type":VIMLocalized(@"vimmachinesettings.window-settings", @"Window Settings"),@"name":self.machine.name,@"CommandString":sender.identifier,@"RunCommandAsShell":@NO,@"ProfileCurrentVersion":@2.08};
        if(![NSFileManager.defaultManager createDirectoryAtURL:directory withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions:@0700} error:&failure]||![settings writeToURL:profile error:&failure]||![NSWorkspace.sharedWorkspace openURL:profile])
            VIMPresentError(failure?:[NSError errorWithDomain:@"VirtualIntelMac.RemoteLogin" code:1 userInfo:@{NSLocalizedDescriptionKey:VIMLocalized(@"settings.terminal-couldn-t-open-this-connection-use-copy-command-and", @"Terminal couldn’t open this connection. Use Copy Command and paste it into Terminal.")}],self.window);
        return;
    }
    // Finder connects over the VM's network, not the guest-control socket.
    // Let Finder report SMB errors even if guest tools are busy or unavailable.
    NSURL *url=[NSURL URLWithString:sender.identifier];
    if(url)[NSWorkspace.sharedWorkspace openURL:url];
}
- (void)openGuestConnection:(NSButton *)sender {
    NSString *title=sender.title;sender.enabled=NO;sender.title=VIMLocalized(@"settings.opening", @"Opening…");
    [VIMSession openHostConnection:[NSURL URLWithString:sender.identifier] inMachine:self.machine completion:^(NSError *error){
        sender.title=title;sender.enabled=YES;if(error)VIMPresentError(error,self.window);
    }];
}
- (void)openSharing:(id)sender {[NSWorkspace.sharedWorkspace openURL:[NSURL URLWithString:@"x-apple.systempreferences:com.apple.preferences.sharing"]];}
- (void)microphone:(id)sender {
    [VIMMachineSettings requestMicrophoneAccessFromWindow:self.window];
}
- (void)updateSharedFoldersChrome {
    NSUInteger count=self.sharedFoldersItems.count;
    self.sharedFoldersEmptyView.hidden=(count>0);
    [self.sharedFoldersActions setEnabled:(self.sharedFoldersTable.selectedRowIndexes.count>0) forSegment:1];
    if(self.sharedFoldersTransientStatus.length) {
        self.sharedFoldersFooterLabel.stringValue=self.sharedFoldersTransientStatus;
        return;
    }
    if(count==0) {
        self.sharedFoldersFooterLabel.stringValue=VIMLocalized(@"settings.sharing.footer-empty-hint", @"Drag folders here to share");
    } else if(count==1) {
        self.sharedFoldersFooterLabel.stringValue=VIMLocalized(@"settings.sharing.footer-count-one", @"1 folder · Double-click to show in Finder");
    } else {
        self.sharedFoldersFooterLabel.stringValue=[NSString stringWithFormat:VIMLocalized(@"settings.sharing.footer-count-many", @"%lu folders · Double-click to show in Finder"),(unsigned long)count];
    }
}
- (void)showTransientSharedFoldersStatus:(NSString *)status {
    [self.sharedFoldersStatusTimer invalidate];
    self.sharedFoldersTransientStatus=status;
    [self updateSharedFoldersChrome];
    __weak typeof(self) weakSelf=self;
    self.sharedFoldersStatusTimer=[NSTimer scheduledTimerWithTimeInterval:3.5 repeats:NO block:^(NSTimer *timer){
        (void)timer;
        VIMConfigurationWindow *s=weakSelf;
        if(!s)return;
        s.sharedFoldersStatusTimer=nil;
        s.sharedFoldersTransientStatus=nil;
        [s updateSharedFoldersChrome];
    }];
}
- (void)reloadSharedFoldersTableSelectingPaths:(nullable NSArray<NSString *> *)preferredPaths {
    if(!self.sharedFoldersTable)return;
    NSMutableSet<NSString *> *pathsToSelect=[NSMutableSet set];
    if(preferredPaths.count) {
        for(NSString *p in preferredPaths)[pathsToSelect addObject:VIMNormalizedSharedFolderPath(p)];
    } else {
        [self.sharedFoldersTable.selectedRowIndexes enumerateIndexesUsingBlock:^(NSUInteger idx, BOOL *stop){
            (void)stop;
            if(idx<self.sharedFoldersItems.count) {
                NSString *p=self.sharedFoldersItems[idx][@"Path"];
                if([p isKindOfClass:NSString.class])[pathsToSelect addObject:VIMNormalizedSharedFolderPath(p)];
            }
        }];
    }
    NSDictionary *c=self.machine.editableConfiguration;
    NSArray<NSDictionary *> *latest=[c[@"SharedFolders"] isKindOfClass:NSArray.class]?c[@"SharedFolders"]:@[];
    self.sharedFoldersItems=[latest copy];
    [self.sharedFoldersTable reloadData];
    NSMutableIndexSet *newSelection=[NSMutableIndexSet indexSet];
    for(NSUInteger i=0;i<self.sharedFoldersItems.count;i++) {
        NSString *p=self.sharedFoldersItems[i][@"Path"];
        if([p isKindOfClass:NSString.class]&&[pathsToSelect containsObject:VIMNormalizedSharedFolderPath(p)]) {
            [newSelection addIndex:i];
        }
    }
    if(newSelection.count) {
        [self.sharedFoldersTable selectRowIndexes:newSelection byExtendingSelection:NO];
        [self.sharedFoldersTable scrollRowToVisible:(NSInteger)newSelection.firstIndex];
    } else {
        [self.sharedFoldersTable deselectAll:nil];
    }
    [self updateSharedFoldersChrome];
}
- (NSIndexSet *)targetSharedFolderIndexesForContextMenu {
    NSInteger clicked=self.sharedFoldersTable.clickedRow;
    if(clicked>=0&&clicked<(NSInteger)self.sharedFoldersItems.count) {
        if([self.sharedFoldersTable.selectedRowIndexes containsIndex:(NSUInteger)clicked]) {
            return self.sharedFoldersTable.selectedRowIndexes;
        }
        return [NSIndexSet indexSetWithIndex:(NSUInteger)clicked];
    }
    return self.sharedFoldersTable.selectedRowIndexes;
}
- (NSArray<NSDictionary *> *)sharedFolderEntriesForIndexes:(NSIndexSet *)indexes {
    NSMutableArray<NSDictionary *> *result=[NSMutableArray new];
    [indexes enumerateIndexesUsingBlock:^(NSUInteger idx, BOOL *stop){
        (void)stop;
        if(idx<self.sharedFoldersItems.count)[result addObject:self.sharedFoldersItems[idx]];
    }];
    return result;
}
- (void)menuNeedsUpdate:(NSMenu *)menu {
    if(menu!=self.sharedFoldersContextMenu)return;
    [menu removeAllItems];
    NSIndexSet *indexes=[self targetSharedFolderIndexesForContextMenu];
    NSArray<NSDictionary *> *entries=[self sharedFolderEntriesForIndexes:indexes];
    if(!entries.count)return;

    NSMenuItem *revealItem=[[NSMenuItem alloc] initWithTitle:VIMLocalized(@"settings.sharing.menu-reveal", @"Reveal in Finder") action:@selector(contextRevealSharedFolder:) keyEquivalent:@""];
    revealItem.target=self;
    if(entries.count==1) {
        NSString *path=[entries.firstObject[@"Path"] isKindOfClass:NSString.class]?entries.firstObject[@"Path"]:@"";
        revealItem.enabled=VIMSharedFolderPathExistsAsDirectory(path);
    } else {
        revealItem.enabled=NO;
    }
    revealItem.representedObject=entries;
    [menu addItem:revealItem];

    NSUInteger roCount=0;
    for(NSDictionary *e in entries)if([e[@"ReadOnly"] boolValue])roCount++;
    NSMenuItem *roItem=[[NSMenuItem alloc] initWithTitle:VIMLocalized(@"settings.sharing.access-read-only", @"Read-Only") action:@selector(contextToggleSharedFolderReadOnly:) keyEquivalent:@""];
    roItem.target=self;
    roItem.enabled=YES;
    roItem.state=(roCount==entries.count)?NSControlStateValueOn:(roCount==0?NSControlStateValueOff:NSControlStateValueMixed);
    roItem.representedObject=entries;
    [menu addItem:roItem];

    [menu addItem:NSMenuItem.separatorItem];

    NSString *removeTitle=(entries.count==1)
        ?VIMLocalized(@"ui.remove", @"Remove")
        :[NSString stringWithFormat:VIMLocalized(@"settings.sharing.menu-remove-many", @"Remove %lu Folders"),(unsigned long)entries.count];
    NSMenuItem *removeItem=[[NSMenuItem alloc] initWithTitle:removeTitle action:@selector(contextRemoveSharedFolders:) keyEquivalent:@""];
    removeItem.target=self;
    removeItem.enabled=YES;
    removeItem.representedObject=entries;
    [menu addItem:removeItem];
}
- (BOOL)commitSharedFolderEdit:(VIMCollectionEdit)edit {
    NSError *error=nil;
    if([VIMSession saveSharingEdit:edit forMachine:self.machine error:&error]) {
        [VIMSession sharedFoldersChangedForMachine:self.machine];
        return YES;
    }
    VIMPresentError(error,self.window);
    if(self.sharedFoldersTable)[self reloadSharedFoldersTableSelectingPaths:nil];
    else [self render];
    return NO;
}
- (void)addSharedFolderURLs:(NSArray<NSURL *> *)urls {
    if(!urls.count)return;
    NSUInteger addedCount=0,dupCount=0;
    NSMutableArray<NSString *> *addedPaths=[NSMutableArray new];
    NSMutableArray<NSString *> *dupPaths=[NSMutableArray new];
    // Keep one scoped transaction per share so a failed HGFS update can
    // compensate only that entry, preserving unrelated concurrent edits.
    for(NSURL *url in urls) {
        NSString *path=VIMNormalizedSharedFolderPath(url.path);
        if(!path.length)continue;
        BOOL duplicate=NO;
        for(NSDictionary *entry in self.machine.editableConfiguration[@"SharedFolders"]) {
            if([VIMNormalizedSharedFolderPath(entry[@"Path"]) isEqual:path]) {
                duplicate=YES;
                [dupPaths addObject:path];
                break;
            }
        }
        if(duplicate){dupCount++;continue;}
        if(![self commitSharedFolderEdit:VIMAddSharedFolder(url.standardizedURL?:url)])return;
        [addedPaths addObject:path];
        addedCount++;
    }
    if(addedCount>0) {
        [self reloadSharedFoldersTableSelectingPaths:addedPaths];
        [self.window makeFirstResponder:self.sharedFoldersTable];
        if(dupCount>0) {
            [self showTransientSharedFoldersStatus:[NSString stringWithFormat:VIMLocalized(@"settings.sharing.status-added-with-duplicates", @"Added %lu; %lu already shared."),(unsigned long)addedCount,(unsigned long)dupCount]];
        }
    } else if(dupCount>0) {
        [self reloadSharedFoldersTableSelectingPaths:dupPaths];
        [self.window makeFirstResponder:self.sharedFoldersTable];
        [self showTransientSharedFoldersStatus:VIMLocalized(@"settings.sharing.status-already-shared", @"Folder is already in the shared list.")];
    }
}
- (void)sharedFoldersSegmentClicked:(NSSegmentedControl *)sender {
    if(sender.selectedSegment==0)[self addSharedFolder:sender];
    else if(sender.selectedSegment==1)[self removeSelectedSharedFolders:sender];
}
- (void)addSharedFolder:(id)sender {
    (void)sender;
    NSOpenPanel *panel=[NSOpenPanel openPanel];
    panel.canChooseFiles=NO;panel.canChooseDirectories=YES;panel.allowsMultipleSelection=YES;
    panel.treatsFilePackagesAsDirectories=NO;
    panel.prompt=VIMLocalized(@"settings.share-folder-prompt", @"Share Folder");
    __weak typeof(self) weakSelf=self;
    [panel beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(response!=NSModalResponseOK||!panel.URLs.count)return;
        [weakSelf addSharedFolderURLs:panel.URLs];
    }];
}
- (void)sharedFolderAccessChanged:(NSPopUpButton *)sender {
    NSDictionary *entry=sender.selectedItem.representedObject;
    if(![entry isKindOfClass:NSDictionary.class])return;
    if(sender.selectedTag==2)return;
    BOOL newReadOnly=(sender.selectedTag==1);
    if(newReadOnly==[entry[@"ReadOnly"] boolValue])return;
    [self commitSharedFolderEdit:VIMChangeSharedFolder(entry,@(newReadOnly))];
}
- (void)removeSelectedSharedFolders:(id)sender {
    (void)sender;
    NSArray<NSDictionary *> *entries=[self sharedFolderEntriesForIndexes:self.sharedFoldersTable.selectedRowIndexes];
    if(!entries.count)return;
    for(NSDictionary *entry in entries)if(![self commitSharedFolderEdit:VIMChangeSharedFolder(entry,nil)])break;
}
- (void)revealSharedFolderEntry:(NSDictionary *)entry {
    if(![entry isKindOfClass:NSDictionary.class])return;
    NSString *name=[entry[@"Name"] isKindOfClass:NSString.class]?entry[@"Name"]:VIMLocalized(@"settings.folder", @"Folder");
    NSString *path=[entry[@"Path"] isKindOfClass:NSString.class]?entry[@"Path"]:@"";
    if(VIMSharedFolderPathExistsAsDirectory(path)) {
        [NSWorkspace.sharedWorkspace activateFileViewerSelectingURLs:@[[NSURL fileURLWithPath:path]]];
        return;
    }
    NSAlert *alert=[NSAlert new];
    alert.alertStyle=NSAlertStyleWarning;
    alert.messageText=VIMLocalized(@"settings.sharing.missing-alert-title", @"Folder Not Found");
    alert.informativeText=[NSString stringWithFormat:VIMLocalized(@"settings.sharing.missing-alert-detail", @"“%@” could not be found at %@. It may have been moved, renamed, or on a disconnected drive."),name,path.stringByAbbreviatingWithTildeInPath];
    [alert addButtonWithTitle:VIMLocalized(@"settings.sharing.missing-alert-remove", @"Remove from List")];
    [alert addButtonWithTitle:VIMLocalized(@"common.cancel", @"Cancel")];
    __weak typeof(self) weakSelf=self;
    VIMPresentAlert(alert,self.window,^(NSModalResponse response){
        if(response==NSAlertFirstButtonReturn) {
            [weakSelf commitSharedFolderEdit:VIMChangeSharedFolder(entry,nil)];
        }
    });
}
- (void)revealDoubleClickedSharedFolder:(id)sender {
    (void)sender;
    NSInteger row=self.sharedFoldersTable.clickedRow;
    if(row<0||row>=(NSInteger)self.sharedFoldersItems.count)return;
    [self revealSharedFolderEntry:self.sharedFoldersItems[(NSUInteger)row]];
}
- (void)contextRevealSharedFolder:(NSMenuItem *)sender {
    NSArray<NSDictionary *> *entries=sender.representedObject;
    if([entries isKindOfClass:NSArray.class]&&entries.count==1) {
        [self revealSharedFolderEntry:entries.firstObject];
    }
}
- (void)contextToggleSharedFolderReadOnly:(NSMenuItem *)sender {
    NSArray<NSDictionary *> *entries=sender.representedObject;
    if(![entries isKindOfClass:NSArray.class]||!entries.count)return;
    BOOL allReadOnly=YES;
    for(NSDictionary *e in entries)if(![e[@"ReadOnly"] boolValue]){allReadOnly=NO;break;}
    for(NSDictionary *entry in entries)if(![self commitSharedFolderEdit:VIMChangeSharedFolder(entry,@(!allReadOnly))])break;
}
- (void)contextRemoveSharedFolders:(NSMenuItem *)sender {
    NSArray<NSDictionary *> *entries=sender.representedObject;
    if(![entries isKindOfClass:NSArray.class]||!entries.count)return;
    for(NSDictionary *entry in entries)if(![self commitSharedFolderEdit:VIMChangeSharedFolder(entry,nil)])break;
}
@end

@implementation VIMMachineSettings
+ (void)checkPaneCyclingForMachine:(VIMMachine *)machine completion:(void (^)(BOOL))completion {
    [self showForMachine:machine window:nil completion:nil];
    VIMConfigurationWindow *controller=nil;
    for(NSWindow *window in NSApp.windows)if([window.windowController isKindOfClass:VIMConfigurationWindow.class]&&
       [[(VIMConfigurationWindow *)window.windowController machine].configuration[@"Identifier"] isEqual:machine.configuration[@"Identifier"]])controller=(id)window.windowController;
    if(!controller){completion(NO);return;}
    __block NSUInteger cycle=0;__block void (^step)(void);
    step=^{
        if(cycle==21){step=nil;completion(YES);return;}
        VIMConfigurationSidebar *outgoing=controller.sidebar;
        NSToolbarItem *item=[[NSToolbarItem alloc] initWithItemIdentifier:cycle%2?kVIMSettingsSectionSharing:kVIMSettingsSectionHardware];
        [controller selectSection:item];[outgoing layoutSubtreeIfNeeded];
        NSArray<NSString *> *cats=controller.categories;
        if(cats.count)controller.selectedCategory=cats[cycle%cats.count];
        [controller render];
        [controller.window.contentView layoutSubtreeIfNeeded];
        NSScrollView *scroll=controller.sidebar.enclosingScrollView;
        if(scroll.verticalScrollElasticity!=NSScrollElasticityNone||scroll.horizontalScrollElasticity!=NSScrollElasticityNone||
           scroll.hasVerticalScroller||scroll.hasHorizontalScroller||
           controller.sidebar.categories.count!=controller.categories.count||
           fabs(NSWidth(controller.window.contentView.bounds)-kVIMSettingsWindowWidth)>.5||
           !VIMConfigurationFormLayoutIsValid(controller.window.contentView)){step=nil;completion(NO);return;}
        cycle++;dispatch_after(dispatch_time(DISPATCH_TIME_NOW,20*NSEC_PER_MSEC),dispatch_get_main_queue(),step);
    };
    step();
}
+ (BOOL)captureForMachine:(VIMMachine *)machine toURL:(NSURL *)URL error:(NSError **)error {
    for(NSWindow *window in NSApp.windows)if([window.windowController isKindOfClass:VIMConfigurationWindow.class]&&
        [[(VIMConfigurationWindow *)window.windowController machine].configuration[@"Identifier"] isEqual:machine.configuration[@"Identifier"]]) {
        NSView *view=window.contentView;[view layoutSubtreeIfNeeded];
        NSBitmapImageRep *bitmap=[view bitmapImageRepForCachingDisplayInRect:view.bounds];
        [view cacheDisplayInRect:view.bounds toBitmapImageRep:bitmap];
        return [[bitmap representationUsingType:NSBitmapImageFileTypePNG properties:@{}] writeToURL:URL options:NSDataWritingAtomic error:error];
    }
    if(error)*error=[NSError errorWithDomain:@"VirtualIntelMac.Configuration" code:1 userInfo:@{NSLocalizedDescriptionKey:VIMLocalized(@"settings.open-this-mac-s-configuration-before-capturing-its-preview", @"Open this virtual machine’s configuration before capturing its preview.")}];
    return NO;
}
+ (void)requestMicrophoneAccessFromWindow:(NSWindow *)window {
    if([AVCaptureDevice authorizationStatusForMediaType:AVMediaTypeAudio]==AVAuthorizationStatusNotDetermined) {
        [AVCaptureDevice requestAccessForMediaType:AVMediaTypeAudio completionHandler:^(BOOL granted){
            if(!granted)dispatch_async(dispatch_get_main_queue(),^{NSAlert *alert=[NSAlert new];alert.messageText=VIMLocalized(@"settings.microphone-access-is-turned-off", @"Microphone access is turned off");alert.informativeText=VIMLocalized(@"settings.you-can-allow-virtual-intel-mac-to-use-this-mac", @"You can allow ChimeraVM to use this Mac’s microphone in Privacy settings.");[alert addButtonWithTitle:VIMLocalized(@"common.ok", @"OK")];VIMPresentAlert(alert,window,nil);});
        }];
    } else [NSWorkspace.sharedWorkspace openURL:[NSURL URLWithString:@"x-apple.systempreferences:com.apple.preference.security?Privacy_Microphone"]];
}
+ (void)showForMachine:(VIMMachine *)machine section:(NSString *)section category:(NSString *)category window:(NSWindow *)window {
    if([category isEqual:kVIMSettingsSectionSharing])category=kVIMSettingsCategoryFileSharing;
    [self showForMachine:machine window:window completion:nil];
    for(NSWindow *candidate in NSApp.windows)if([candidate.windowController isKindOfClass:VIMConfigurationWindow.class]) {
        VIMConfigurationWindow *controller=(id)candidate.windowController;
        if(![controller.machine.configuration[@"Identifier"] isEqual:machine.configuration[@"Identifier"]])continue;
        NSToolbarItem *item=[[NSToolbarItem alloc] initWithItemIdentifier:section];[controller selectSection:item];
        if([controller.categories containsObject:category]){controller.selectedCategory=category;[controller render];}
    }
}
+ (void)showForMachine:(VIMMachine *)machine window:(NSWindow *)window completion:(void (^)(void))completion {
    static NSMutableDictionary<NSString *,VIMConfigurationWindow *> *windows;
    if(!windows)windows=[NSMutableDictionary dictionary];NSString *key=[[[NSUUID alloc] initWithUUIDString:machine.configuration[@"Identifier"]] UUIDString]?:machine.URL.URLByResolvingSymlinksInPath.path;
    VIMConfigurationWindow *controller=windows[key];
    if(!controller){controller=[[VIMConfigurationWindow alloc] initWithMachine:machine];windows[key]=controller;}
    else if(!controller.window.visible){controller.machine=machine;controller.invalidField=NO;[controller render];}
    controller.completion=completion;
    if(controller.window.miniaturized)[controller.window deminiaturize:nil];
    [controller showWindow:nil];[controller.window makeKeyAndOrderFront:nil];
}
@end
