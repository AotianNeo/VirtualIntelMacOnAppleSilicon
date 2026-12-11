#import <AppKit/AppKit.h>
#import <QuartzCore/CAMetalLayer.h>
#import "../VirtualIntelMac/VIMMetalView.h"

#include <stdio.h>
#include <stdlib.h>

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        exit(1); \
    } \
} while (0)

@interface VIMMockDraggingInfo : NSObject <NSDraggingInfo>
@property(nonatomic, strong) NSPasteboard *mockPasteboard;
@property(nonatomic) NSPoint mockLocation;
@property(nonatomic) NSDragOperation mockSourceMask;
@property(nonatomic, weak) NSWindow *mockWindow;
@end

@implementation VIMMockDraggingInfo
@synthesize draggingFormation = _draggingFormation;
@synthesize animatesToDestination = _animatesToDestination;
@synthesize numberOfValidItemsForDrop = _numberOfValidItemsForDrop;
@synthesize springLoadingHighlight = _springLoadingHighlight;
@synthesize draggedImage = _draggedImage;

- (NSWindow *)draggingDestinationWindow { return _mockWindow; }
- (NSDragOperation)draggingSourceOperationMask { return _mockSourceMask; }
- (NSPoint)draggingLocation { return _mockLocation; }
- (NSPoint)draggedImageLocation { return _mockLocation; }
- (NSPasteboard *)draggingPasteboard { return _mockPasteboard; }
- (NSInteger)draggingSequenceNumber { return 1; }
- (id)draggingSource { return nil; }
- (void)slideDraggedImageTo:(NSPoint)screenPoint { (void)screenPoint; }
- (NSArray<NSString *> *)namesOfPromisedFilesDroppedAtDestination:(NSURL *)dropDestination {
    (void)dropDestination;
    return @[];
}
- (void)enumerateDraggingItemsWithOptions:(NSDraggingItemEnumerationOptions)enumOpts
                                  forView:(nullable NSView *)view
                                  classes:(NSArray<Class> *)classArray
                            searchOptions:(NSDictionary<NSPasteboardReadingOptionKey, id> *)searchOptions
                               usingBlock:(void (NS_NOESCAPE ^)(NSDraggingItem *, NSInteger, BOOL *))block {
    (void)enumOpts; (void)view; (void)classArray; (void)searchOptions; (void)block;
}
- (void)resetSpringLoading {}
@end

int main(void)
{
    @autoreleasepool {
        [NSApplication sharedApplication];

        VIMMetalView *view = [[VIMMetalView alloc] initWithFrame:NSMakeRect(0, 0, 1000, 600)];
        CHECK(view != nil);

        /* 1. Registered dragged types must include NSPasteboardTypeFileURL */
        CHECK([view.registeredDraggedTypes containsObject:NSPasteboardTypeFileURL]);

        /* 2. Pure view-to-guest coordinate conversion across scaling & letterboxing */
        CGPoint gpt = CGPointZero;
        CGRect bounds = NSMakeRect(0, 0, 1000, 600);
        CGRect letterbox = NSMakeRect(100, 0, 800, 600);
        CGSize guest800x600 = CGSizeMake(800, 600);

        CHECK([VIMMetalView convertViewPoint:NSMakePoint(100, 600)
                                inViewBounds:bounds contentFrame:letterbox
                              guestPixelSize:guest800x600 toGuestPixelPoint:&gpt]);
        CHECK(gpt.x == 0 && gpt.y == 0); /* Top-left corner */

        CHECK([VIMMetalView convertViewPoint:NSMakePoint(500, 300)
                                inViewBounds:bounds contentFrame:letterbox
                              guestPixelSize:guest800x600 toGuestPixelPoint:&gpt]);
        CHECK(gpt.x == 400 && gpt.y == 300); /* Center */

        CHECK([VIMMetalView convertViewPoint:NSMakePoint(100, 0)
                                inViewBounds:bounds contentFrame:letterbox
                              guestPixelSize:guest800x600 toGuestPixelPoint:&gpt]);
        CHECK(gpt.x == 0 && gpt.y == 599); /* Bottom-left */

        CHECK([VIMMetalView convertViewPoint:NSMakePoint(900, 600)
                                inViewBounds:bounds contentFrame:letterbox
                              guestPixelSize:guest800x600 toGuestPixelPoint:&gpt]);
        CHECK(gpt.x == 799 && gpt.y == 0); /* Top-right */

        /* Side letterbox bar clamps cleanly to edge inside bounds; outside bounds rejects */
        CHECK([VIMMetalView convertViewPoint:NSMakePoint(25, 300)
                                inViewBounds:bounds contentFrame:letterbox
                              guestPixelSize:guest800x600 toGuestPixelPoint:&gpt]);
        CHECK(gpt.x == 0 && gpt.y == 300);
        CHECK(![VIMMetalView convertViewPoint:NSMakePoint(-5, 300)
                                 inViewBounds:bounds contentFrame:letterbox
                               guestPixelSize:guest800x600 toGuestPixelPoint:&gpt]);

        /* Scaled / Retina aspect-fit geometry (view 1920x1080 -> guest 960x540) */
        CHECK([VIMMetalView convertViewPoint:NSMakePoint(960, 810)
                                inViewBounds:NSMakeRect(0, 0, 1920, 1080)
                                contentFrame:NSMakeRect(0, 0, 1920, 1080)
                              guestPixelSize:CGSizeMake(960, 540) toGuestPixelPoint:&gpt]);
        CHECK(gpt.x == 480 && gpt.y == 135);

        /* 3. End-to-end VIMMetalView layout + NSDraggingDestination callbacks */
        view.layer.sublayers.firstObject.bounds = CGRectZero;
        NSWindow *win = [[NSWindow alloc] initWithContentRect:NSMakeRect(0, 0, 1000, 600)
                                                    styleMask:NSWindowStyleMaskTitled
                                                      backing:NSBackingStoreBuffered
                                                        defer:YES];
        win.contentView = view;
        view.frame = NSMakeRect(0, 0, 1000, 600);
        /* Trigger CAMetalLayer layout using drawableSize */
        CAMetalLayer *layer = (CAMetalLayer *)view.layer.sublayers.firstObject;
        layer.drawableSize = CGSizeMake(800, 600);
        [view layout];
        CHECK(fabs(layer.frame.origin.x - 100.0) < 0.5 &&
              fabs(layer.frame.size.width - 800.0) < 0.5 &&
              fabs(layer.frame.size.height - 600.0) < 0.5);

        NSPasteboard *pb = [NSPasteboard pasteboardWithUniqueName];
        VIMMockDraggingInfo *info = [VIMMockDraggingInfo new];
        info.mockWindow = win;
        info.mockPasteboard = pb;
        info.mockSourceMask = NSDragOperationCopy | NSDragOperationGeneric;
        info.mockLocation = NSMakePoint(500, 450); /* Should map to (400, 150) */

        __block NSInteger enters = 0;
        __block NSInteger updates = 0;
        __block NSInteger exits = 0;
        __block NSInteger drops = 0;
        __block CGPoint lastPt = CGPointZero;
        __block NSArray<NSURL *> *lastURLs = nil;

        view.dragEnteredHandler = ^NSDragOperation(NSArray<NSURL *> *fileURLs, CGPoint pt) {
            enters++;
            lastURLs = fileURLs;
            lastPt = pt;
            return NSDragOperationCopy;
        };
        view.dragUpdatedHandler = ^NSDragOperation(NSArray<NSURL *> *fileURLs, CGPoint pt) {
            (void)fileURLs;
            updates++;
            lastPt = pt;
            return NSDragOperationCopy;
        };
        view.dragExitedHandler = ^{ exits++; };
        view.dragDropHandler = ^BOOL(NSArray<NSURL *> *fileURLs, CGPoint pt) {
            drops++;
            lastURLs = fileURLs;
            lastPt = pt;
            return YES;
        };

        /* Plain text pasteboard (no file URLs) must be rejected */
        [pb clearContents];
        [pb setString:@"not a file" forType:NSPasteboardTypeString];
        CHECK([view draggingEntered:info] == NSDragOperationNone);
        CHECK([view performDragOperation:info] == NO);
        CHECK(enters == 0 && drops == 0);

        /* File URL pasteboard accepted with accurate coordinates */
        NSURL *tmpURL = [NSURL fileURLWithPath:@"/tmp"];
        [pb clearContents];
        [pb writeObjects:@[tmpURL]];
        CHECK([view draggingEntered:info] == NSDragOperationCopy);
        CHECK(enters == 1 && lastURLs.count == 1 &&
              [lastURLs.firstObject.path isEqualToString:@"/tmp"] &&
              lastPt.x == 400 && lastPt.y == 150);

        info.mockLocation = NSMakePoint(300, 150); /* normX = 0.25 -> 200, normY = 0.75 -> 450 */
        CHECK([view draggingUpdated:info] == NSDragOperationCopy);
        CHECK(updates == 1 && lastPt.x == 200 && lastPt.y == 450);

        /* Rejecting handler inside dragUpdatedHandler suppresses NSDragOperationCopy */
        __block NSDragOperation (^origUpdate)(NSArray<NSURL *> *, CGPoint) = view.dragUpdatedHandler;
        view.dragUpdatedHandler = ^NSDragOperation(NSArray<NSURL *> *fileURLs, CGPoint pt) {
            (void)fileURLs; (void)pt;
            return NSDragOperationNone;
        };
        CHECK([view draggingUpdated:info] == NSDragOperationNone);
        view.dragUpdatedHandler = origUpdate;

        [view draggingExited:info];
        CHECK(exits == 1);

        CHECK([view prepareForDragOperation:info] == YES);
        CHECK([view performDragOperation:info] == YES);
        CHECK(drops == 1 && lastPt.x == 200 && lastPt.y == 450);

        /* Sleeping display suppresses drags */
        view.displaySleeping = YES;
        CHECK([view draggingEntered:info] == NSDragOperationNone);
        CHECK([view performDragOperation:info] == NO);
        CHECK(drops == 1);
        view.displaySleeping = NO;

        [pb releaseGlobally];
        win.contentView = nil;
        printf("ALL PASS: VIMMetalView DnD registration, coordinate mapping, and NSDraggingDestination verified!\n");
        return 0;
    }
}
