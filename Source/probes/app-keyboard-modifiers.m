#import "VIMMetalView.h"
#import <IOKit/hidsystem/IOLLEvent.h>
#import "VIMKeyboardLayout.h"

@interface VIMMetalView (InputFixture)
- (void)routeCapturedKey:(NSEvent *)event;
- (BOOL)recaptureOnReleaseTap:(NSEvent *)event;
- (BOOL)canCaptureInput;
- (void)captureInput;
- (void)applyRelativeMouseWarpAndAssociation:(BOOL)relative;
@end
// Exercise production routing without pausing the host's system shortcuts.
// Never post a key to the host or another process.
@interface VIMInputFixtureView : VIMMetalView
@property BOOL simulatedAppActive;
@property NSUInteger relativeDecoupleCount;
@property NSUInteger relativeAssociateCount;
@property BOOL simulatedDecoupled;
@end
@implementation VIMInputFixtureView
- (instancetype)initWithFrame:(NSRect)frame {
    if((self=[super initWithFrame:frame]))_simulatedAppActive=YES;
    return self;
}
- (BOOL)canCaptureInput {
    return self.inputHandler&&self.simulatedAppActive&&self.window.isKeyWindow&&!self.window.attachedSheet;
}
- (void)captureInput {
    if(self.window&&(![self canCaptureInput]||self.window.firstResponder!=self))return;
    [self setValue:@YES forKey:@"inputCaptured"];
}
- (void)applyRelativeMouseWarpAndAssociation:(BOOL)relative {
    if(relative) {
        self.relativeDecoupleCount++;
        self.simulatedDecoupled=YES;
    } else if(self.simulatedDecoupled) {
        self.relativeAssociateCount++;
        self.simulatedDecoupled=NO;
    }
}
@end
// Stands in for the frontmost VM window, which only a running app can have.
@interface VIMKeyFixtureWindow : NSWindow
@property NSWindow *simulatedAttachedSheet;
@end
@implementation VIMKeyFixtureWindow
- (BOOL)isKeyWindow {return YES;}
- (NSWindow *)attachedSheet {return self.simulatedAttachedSheet?:[super attachedSheet];}
@end
// Fixture mouse-move event carrying raw relative deltas without posting host events.
@interface VIMRelativeMoveEvent : NSEvent
@property CGFloat relX,relY;
@end
@implementation VIMRelativeMoveEvent
- (CGFloat)deltaX {return self.relX;}
- (CGFloat)deltaY {return self.relY;}
@end

// Direct method test only: never injects events into another app or the OS.
static NSEvent *Flags(unsigned short key, NSEventModifierFlags flags) {
    return [NSEvent keyEventWithType:NSEventTypeFlagsChanged location:NSZeroPoint
        modifierFlags:flags timestamp:0 windowNumber:0 context:nil
        characters:@"" charactersIgnoringModifiers:@"" isARepeat:NO keyCode:key];
}
static NSEvent *Key(unsigned short key, BOOL down, NSString *characters) {
    return [NSEvent keyEventWithType:down?NSEventTypeKeyDown:NSEventTypeKeyUp location:NSZeroPoint
        modifierFlags:0 timestamp:0 windowNumber:0 context:nil characters:characters
        charactersIgnoringModifiers:characters isARepeat:NO keyCode:key];
}
int main(void) { @autoreleasepool {
    [NSApplication sharedApplication];[NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
    VIMInputFixtureView *view=[[VIMInputFixtureView alloc] initWithFrame:NSMakeRect(0,0,32,32)];
    [view captureInput];
    NSMutableArray *events=[NSMutableArray array];
    __block NSArray *lastBatch=nil;
    view.inputHandler=^(NSArray *batch){lastBatch=batch;[events addObjectsFromArray:batch];};
    [view flagsChanged:Flags(0,NSEventModifierFlagShift)];
    [view flagsChanged:Flags(0,0)];
    [view flagsChanged:Flags(60,NSEventModifierFlagShift)];
    [view flagsChanged:Flags(60,0)];
    [view flagsChanged:Flags(63,NSEventModifierFlagFunction)];
    [view flagsChanged:Flags(63,0)];
    NSArray *expected=@[@"shift",@"shift",@"shift_r",@"shift_r"];
    if(events.count!=expected.count)return 1;
    for(NSUInteger i=0;i<expected.count;i++) {
        NSDictionary *data=events[i][@"data"];
        if(![data[@"key"][@"data"] isEqual:expected[i]] ||
           [data[@"down"] boolValue]!=(i%2==0))return 2;
    }
    [events removeAllObjects];
    [view flagsChanged:Flags(55,NSEventModifierFlagCommand)];
    NSEvent *key=[NSEvent keyEventWithType:NSEventTypeKeyDown location:NSZeroPoint modifierFlags:NSEventModifierFlagCommand timestamp:0 windowNumber:0 context:nil characters:@"q" charactersIgnoringModifiers:@"q" isARepeat:NO keyCode:12];
    [view keyDown:key];[view flagsChanged:Flags(55,0)];
    NSCAssert([events.lastObject[@"data"][@"key"][@"data"] isEqual:@"q"]&&![events.lastObject[@"data"][@"down"] boolValue],@"Command release must release a shortcut whose key-up AppKit consumed");
    [events removeAllObjects];[view flagsChanged:Flags(55,0)];
    NSCAssert(!events.count&&![[view valueForKey:@"pressedKeys"] count],@"A duplicate release must never press Command");
    [view flagsChanged:Flags(55,NSEventModifierFlagCommand|NX_DEVICELCMDKEYMASK)];
    [view flagsChanged:Flags(54,NSEventModifierFlagCommand|NX_DEVICELCMDKEYMASK|NX_DEVICERCMDKEYMASK)];
    [view flagsChanged:Flags(55,NSEventModifierFlagCommand|NX_DEVICERCMDKEYMASK)];
    NSCAssert([[view valueForKey:@"pressedKeys"] isEqual:[NSSet setWithObject:@"meta_r"]],@"Left Command release preserves the held right Command");
    NSUInteger count=events.count;
    [view flagsChanged:Flags(55,NSEventModifierFlagCommand|NX_DEVICERCMDKEYMASK)];
    NSCAssert(events.count==count,@"Duplicate left release while right is held is idempotent");
    [view flagsChanged:Flags(54,0)];NSCAssert(![[view valueForKey:@"pressedKeys"] count],@"Both sides released");
    VIMKeyFixtureWindow *window=[[VIMKeyFixtureWindow alloc] initWithContentRect:NSMakeRect(0,0,100,100) styleMask:NSWindowStyleMaskTitled backing:NSBackingStoreBuffered defer:NO];
    window.contentView=view;[window makeFirstResponder:view];[events removeAllObjects];
    [view releaseInputCapture];[events removeAllObjects];
    NSCAssert(![view performKeyEquivalent:key]&&!events.count,@"Uncaptured Command-Q belongs to the host, not the guest");
    [view flagsChanged:Flags(55,NSEventModifierFlagCommand)];[view keyUp:key];
    NSCAssert(!events.count,@"Uncaptured modifier and key-up events must not reach the guest");
    view.releaseWithControlOption=YES;
    [view captureInput];[view keyDown:key];
    [view routeCapturedKey:Flags(58,NSEventModifierFlagControl|NSEventModifierFlagOption)];
    NSCAssert(view.inputCaptured,@"Pressing the release keys alone does not release yet");
    [view routeCapturedKey:Flags(58,NSEventModifierFlagControl)];
    NSCAssert(!view.inputCaptured&&window.firstResponder!=view&&![[view valueForKey:@"pressedKeys"] count],@"Control-Option releases keyboard focus and all guest keys");
    NSCAssert(lastBatch.count==5,@"The two held keys and three mouse buttons release in one transport request");
    // Once released, a tap of the same keys captures again; a shortcut does not.
    NSCAssert(![view recaptureOnReleaseTap:Flags(58,NSEventModifierFlagControl|NSEventModifierFlagOption)]&&!view.inputCaptured,@"Pressing the release keys alone does not capture yet");
    NSCAssert(![view recaptureOnReleaseTap:Key(53,YES,@"\e")],@"A key during the press is a shortcut, not a tap");
    NSCAssert(![view recaptureOnReleaseTap:Flags(58,NSEventModifierFlagControl)]&&!view.inputCaptured,@"Control-Option-Escape does not capture");
    [view recaptureOnReleaseTap:Flags(59,0)];
    NSCAssert(![view recaptureOnReleaseTap:Flags(58,NSEventModifierFlagControl|NSEventModifierFlagOption)],@"Pressing again arms a new tap");
    NSCAssert([view recaptureOnReleaseTap:Flags(58,NSEventModifierFlagControl)]&&view.inputCaptured&&window.firstResponder==view,@"A tap of Control-Option captures again");
    NSTextView *field=[NSTextView new];[window.contentView addSubview:field];[view releaseInputCapture];[window makeFirstResponder:field];
    [view recaptureOnReleaseTap:Flags(59,0)];[view recaptureOnReleaseTap:Flags(58,NSEventModifierFlagControl|NSEventModifierFlagOption)];
    NSCAssert(![view recaptureOnReleaseTap:Flags(58,NSEventModifierFlagControl)]&&!view.inputCaptured,@"A tap never takes focus from a text field");
    [field removeFromSuperview];
    // A shortcut that includes the release keys goes to the guest instead.
    [window makeFirstResponder:view];[view captureInput];[events removeAllObjects];
    [view routeCapturedKey:Flags(58,NSEventModifierFlagControl|NSEventModifierFlagOption)];
    [view routeCapturedKey:Key(53,YES,@"\e")];[view routeCapturedKey:Key(53,NO,@"\e")];
    [view routeCapturedKey:Flags(58,NSEventModifierFlagControl)];[view routeCapturedKey:Flags(59,0)];
    NSCAssert(view.inputCaptured,@"Control-Option-Escape goes to the guest without releasing");
    NSCAssert([[events valueForKeyPath:@"data.key.data"] containsObject:@"esc"],@"The guest receives Escape");
    [view releaseInputCapture];
    [window makeFirstResponder:view];[view captureInput];[view keyDown:key];
    [window makeFirstResponder:window];
    NSCAssert(!view.inputCaptured&&![[view valueForKey:@"pressedKeys"] count],@"Moving keyboard focus within a window releases held guest keys");
    [window makeFirstResponder:view];[view captureInput];[events removeAllObjects];
    NSDictionary *international=@{@10:@"less",@50:@"grave_accent",@71:@"num_lock",@81:@"kp_equals",
        @93:@"yen",@94:@"ro",@95:@0x5c,@102:@"lang2",@104:@"lang1",@114:@"help",
        @105:@"f13",@107:@"f14",@113:@"f15",@106:@"f16",@64:@"f17",@79:@"f18",@80:@"f19",@90:@"f20"};
    for(NSNumber *code in international) {
        [view keyDown:Key(code.unsignedShortValue,YES,@"あ")];
        [view keyUp:Key(code.unsignedShortValue,NO,@"é")];
        NSCAssert(events.count==2,@"Each ISO/JIS/keypad/function position must have a press and release");
        for(NSUInteger i=0;i<2;i++) {
            NSDictionary *data=events[i][@"data"],*value=data[@"key"];
            NSCAssert([value[@"data"] isEqual:international[code]]&&[data[@"down"] boolValue]==(i==0),@"Physical position, not Unicode characters, determines the key");
            NSCAssert([value[@"type"] isEqual:[international[code] isKindOfClass:NSNumber.class]?@"number":@"qcode"],@"Preserve the QNUM-only JIS keypad-comma identity");
        }
        [events removeAllObjects];
    }
    [view keyDown:Key(95,YES,@",")];[events removeAllObjects];[view releaseInputCapture];
    NSDictionary *commaValue=@{@"type":@"number",@"data":@0x5c};
    NSCAssert([events[0][@"data"][@"key"] isEqual:commaValue]&&![events[0][@"data"][@"down"] boolValue],@"Focus loss must release numeric keys without inventing a QCode");
    // Lifecycle hardening: inactive app, detached handler, attached sheet,
    // window close, and view removal must release or refuse input capture.
    {
        VIMMetalView *realView=[[VIMMetalView alloc] initWithFrame:NSMakeRect(0,0,32,32)];
        NSCAssert(![realView respondsToSelector:NSSelectorFromString(@"eventTap")],@"VIMMetalView must not install a CGEventTap or trigger Accessibility prompts");
        realView.inputHandler=^(NSArray *batch){};
        VIMKeyFixtureWindow *bgWindow=[[VIMKeyFixtureWindow alloc] initWithContentRect:NSMakeRect(0,0,100,100) styleMask:NSWindowStyleMaskTitled backing:NSBackingStoreBuffered defer:NO];
        bgWindow.contentView=realView;[bgWindow makeFirstResponder:realView];
        NSCAssert(!NSApp.isActive,@"Headless test app stands in for an inactive/--background app");
        [realView captureInput];
        NSCAssert(!realView.inputCaptured&&![[realView valueForKey:@"pausesSystemShortcuts"] boolValue],@"Production captureInput refuses to capture or pause global hotkeys while app is inactive");
        bgWindow.contentView=nil;
    }
    void (^savedHandler)(NSArray *)=view.inputHandler;
    [window makeFirstResponder:view];[view captureInput];
    NSCAssert(view.inputCaptured,@"Active fixture window captures input");
    view.inputHandler=nil;
    NSCAssert(!view.inputCaptured,@"Clearing inputHandler releases capture");
    [view recaptureOnReleaseTap:Flags(59,0)];[view recaptureOnReleaseTap:Flags(58,NSEventModifierFlagControl|NSEventModifierFlagOption)];
    NSCAssert(![view recaptureOnReleaseTap:Flags(58,NSEventModifierFlagControl)]&&!view.inputCaptured,@"Tap cannot recapture after inputHandler is cleared");
    view.inputHandler=savedHandler;
    [window makeFirstResponder:view];[view captureInput];
    NSCAssert(view.inputCaptured,@"Restored inputHandler allows capture again");
    view.simulatedAppActive=NO;
    [NSNotificationCenter.defaultCenter postNotificationName:NSApplicationDidResignActiveNotification object:NSApp];
    NSCAssert(!view.inputCaptured,@"App resigning active releases capture");
    [view recaptureOnReleaseTap:Flags(59,0)];[view recaptureOnReleaseTap:Flags(58,NSEventModifierFlagControl|NSEventModifierFlagOption)];
    NSCAssert(![view recaptureOnReleaseTap:Flags(58,NSEventModifierFlagControl)]&&!view.inputCaptured,@"Tap cannot recapture while app is inactive");
    view.simulatedAppActive=YES;
    window.simulatedAttachedSheet=[[NSWindow alloc] initWithContentRect:NSMakeRect(0,0,40,40) styleMask:NSWindowStyleMaskTitled backing:NSBackingStoreBuffered defer:NO];
    [window makeFirstResponder:view];[view captureInput];
    NSCAssert(!view.inputCaptured,@"Attached sheet blocks captureInput");
    [view recaptureOnReleaseTap:Flags(59,0)];[view recaptureOnReleaseTap:Flags(58,NSEventModifierFlagControl|NSEventModifierFlagOption)];
    NSCAssert(![view recaptureOnReleaseTap:Flags(58,NSEventModifierFlagControl)]&&!view.inputCaptured,@"Attached sheet blocks recapture tap");
    window.simulatedAttachedSheet=nil;
    [window makeFirstResponder:view];[view captureInput];
    NSCAssert(view.inputCaptured,@"Dismissing sheet allows capture again");
    [NSNotificationCenter.defaultCenter postNotificationName:NSWindowWillCloseNotification object:window];
    NSCAssert(!view.inputCaptured,@"Window close notification releases capture");
    [window makeFirstResponder:view];[view captureInput];
    NSCAssert(view.inputCaptured,@"Re-captured before detaching from window");
    window.contentView=[NSView new];
    NSCAssert(!view.inputCaptured,@"Removing view from its window releases capture");
    window.contentView=view;[window makeFirstResponder:view];
    [view captureInput];[events removeAllObjects];view.appleISOKeyboard=YES;
    for(NSNumber *code in @[@10,@50]) {
        [view keyDown:Key(code.unsignedShortValue,YES,@"§")];[view keyUp:Key(code.unsignedShortValue,NO,@"§")];
    }
    NSCAssert([events[0][@"data"][@"key"][@"data"] isEqual:@"grave_accent"]&&[events[2][@"data"][@"key"][@"data"] isEqual:@"less"],@"Virtual ISO reverses Apple's USB-to-Carbon swap exactly once");
    NSCAssert([VIMKeyboardLayoutName(kKeyboardANSI) isEqual:@"ansi"]&&[VIMKeyboardLayoutName(kKeyboardISO) isEqual:@"iso"]&&[VIMKeyboardLayoutName(kKeyboardJIS) isEqual:@"jis"],@"Preserve each physical keyboard kind independently of language");
    // Relative mouse mode: --background/inactive refusal, supportsRelativeMouseMode
    // gating, Cmd+Shift+M toggle, 3-state clearGuestCursor sprite hiding, rel deltas,
    // and focus/lifecycle re-association without warping the host cursor in tests.
    {
        VIMMetalView *bgView=[[VIMMetalView alloc] initWithFrame:NSMakeRect(0,0,32,32)];
        bgView.inputHandler=^(NSArray *batch){};
        bgView.supportsRelativeMouseMode=YES;
        VIMKeyFixtureWindow *bgWindow=[[VIMKeyFixtureWindow alloc] initWithContentRect:NSMakeRect(0,0,100,100) styleMask:NSWindowStyleMaskTitled backing:NSBackingStoreBuffered defer:NO];
        bgWindow.contentView=bgView;[bgWindow makeFirstResponder:bgView];
        bgView.relativeMouseMode=YES;
        NSCAssert(!bgView.relativeMouseMode&&![[bgView valueForKey:@"cursorDecoupled"] boolValue],@"Production relativeMouseMode refuses to warp or decouple pointer while app is inactive/--background");
        bgWindow.contentView=nil;
    }
    [window makeFirstResponder:view];[view captureInput];[events removeAllObjects];
    NSEvent *cmdShiftM=[NSEvent keyEventWithType:NSEventTypeKeyDown location:NSZeroPoint
        modifierFlags:(NSEventModifierFlagCommand|NSEventModifierFlagShift) timestamp:0 windowNumber:window.windowNumber
        context:nil characters:@"M" charactersIgnoringModifiers:@"m" isARepeat:NO keyCode:46];
    view.supportsRelativeMouseMode=NO;
    view.relativeMouseMode=YES;
    NSCAssert(!view.relativeMouseMode&&!view.relativeDecoupleCount,@"Unsupported guest refuses relativeMouseMode");
    [view routeCapturedKey:cmdShiftM];
    NSCAssert(!view.relativeMouseMode&&events.count>0,@"Unsupported guest forwards Cmd+Shift+M to guest instead of toggling relative mode");
    [events removeAllObjects];
    __block NSUInteger observerCalls=0;
    view.supportsRelativeMouseMode=YES;
    view.relativeMouseModeObserver=^{observerCalls++;};
    [view routeCapturedKey:cmdShiftM];
    NSCAssert(view.relativeMouseMode&&view.relativeDecoupleCount==1&&view.simulatedDecoupled&&observerCalls==1&&!events.count,@"Cmd+Shift+M enables relative mouse mode without forwarding M to guest");
    uint8_t cursorBytes[4*4*4];memset(cursorBytes,0xff,sizeof(cursorBytes));
    [view setGuestCursorPixels:[NSData dataWithBytes:cursorBytes length:sizeof(cursorBytes)] width:4 height:4 hotspot:NSMakePoint(1,1)];
    [view setGuestCursorVisible:YES];
    NSImageView *sprite=[view valueForKey:@"relativeCursorView"];
    NSCAssert(sprite&&!sprite.hidden,@"Hardware cursor glyph shows relativeCursorView while visible in relative mode");
    [view clearGuestCursor];
    NSCAssert(sprite.hidden&&![view valueForKey:@"guestCursorImage"],@"clearGuestCursor (operation 5 0x0) clears guestCursorImage and hides relativeCursorView");
    [events removeAllObjects];
    VIMRelativeMoveEvent *relMove=[VIMRelativeMoveEvent new];
    relMove.relX=12;relMove.relY=-7;
    [view mouseMoved:relMove];
    NSCAssert(events.count==2&&[events[0][@"type"] isEqual:@"rel"]&&[events[0][@"data"][@"value"] intValue]==12&&
              [events[1][@"type"] isEqual:@"rel"]&&[events[1][@"data"][@"value"] intValue]==-7,
              @"Relative mode mouseMoved emits rel x/y deltas");
    [events removeAllObjects];
    NSEvent *clickDown=[NSEvent mouseEventWithType:NSEventTypeLeftMouseDown location:NSMakePoint(20,20)
        modifierFlags:0 timestamp:0 windowNumber:window.windowNumber context:nil eventNumber:1 clickCount:1 pressure:1];
    [view mouseDown:clickDown];
    NSCAssert(events.count==1&&[events[0][@"type"] isEqual:@"btn"],@"Relative mode click emits btn without abs motion");
    [events removeAllObjects];
    [view releaseInputCapture];
    NSCAssert(!view.relativeMouseMode&&!view.simulatedDecoupled&&view.relativeAssociateCount==1&&observerCalls==2,@"releaseInputCapture disables relative mouse mode and re-associates host cursor");
    [window makeFirstResponder:view];[view captureInput];
    view.relativeMouseMode=YES;
    NSCAssert(view.relativeMouseMode&&view.relativeDecoupleCount==2,@"Re-entering relative mode succeeds while active");
    view.simulatedAppActive=NO;
    [NSNotificationCenter.defaultCenter postNotificationName:NSApplicationDidResignActiveNotification object:NSApp];
    NSCAssert(!view.relativeMouseMode&&!view.simulatedDecoupled&&view.relativeAssociateCount==2,@"Resigning active exits relative mode and re-associates host cursor");
    view.simulatedAppActive=YES;
    window.simulatedAttachedSheet=[[NSWindow alloc] initWithContentRect:NSMakeRect(0,0,40,40) styleMask:NSWindowStyleMaskTitled backing:NSBackingStoreBuffered defer:NO];
    view.relativeMouseMode=YES;
    NSCAssert(!view.relativeMouseMode&&!view.simulatedDecoupled,@"Attached sheet blocks entering relative mouse mode");
    window.simulatedAttachedSheet=nil;
    [window makeFirstResponder:view];[view captureInput];
    view.relativeMouseMode=YES;
    NSCAssert(view.relativeMouseMode&&view.relativeDecoupleCount==3,@"Sheet dismissal allows relative mode again");
    view.inputHandler=nil;
    NSCAssert(!view.relativeMouseMode&&!view.simulatedDecoupled&&view.relativeAssociateCount==3,@"Clearing inputHandler exits relative mode and re-associates host cursor");
    view.relativeMouseModeObserver=nil;
    // Focus-return CJK IME capture: returning via Cmd+Tab or window-key transition
    // while VIMMetalView still owns firstResponder must re-arm captureInput so an
    // immediate bare Shift tap (Windows IME EN/CN toggle) or Win+Space reaches the
    // guest without requiring a click, while preserving intentional Ctrl+Opt release.
    view.inputHandler=savedHandler;
    view.simulatedAppActive=YES;
    [window makeFirstResponder:view];[view captureInput];[events removeAllObjects];
    [NSNotificationCenter.defaultCenter postNotificationName:NSWindowDidResignKeyNotification object:window];
    NSCAssert(!view.inputCaptured&&window.firstResponder==view,@"Resigning key window releases capture while keeping responder ownership");
    [NSNotificationCenter.defaultCenter postNotificationName:NSWindowDidBecomeKeyNotification object:window];
    NSCAssert(view.inputCaptured,@"Becoming key window while owning firstResponder restores capture for IME hotkeys");
    [events removeAllObjects];
    [view flagsChanged:Flags(56,NSEventModifierFlagShift|NX_DEVICELSHIFTKEYMASK)];
    [view flagsChanged:Flags(56,0)];
    NSCAssert(events.count==2&&[events[0][@"data"][@"key"][@"data"] isEqual:@"shift"]&&[events[0][@"data"][@"down"] boolValue]&&
              [events[1][@"data"][@"key"][@"data"] isEqual:@"shift"]&&![events[1][@"data"][@"down"] boolValue],
              @"Immediate bare Left Shift tap after focus return reaches guest IME");
    [events removeAllObjects];
    view.simulatedAppActive=NO;
    [NSNotificationCenter.defaultCenter postNotificationName:NSApplicationDidResignActiveNotification object:NSApp];
    NSCAssert(!view.inputCaptured,@"App deactivation releases capture");
    view.simulatedAppActive=YES;
    [NSNotificationCenter.defaultCenter postNotificationName:NSApplicationDidBecomeActiveNotification object:NSApp];
    NSCAssert(view.inputCaptured,@"App reactivation while owning firstResponder restores capture");
    // Explicit Ctrl+Opt release clears firstResponder, so focus return must NOT silently recapture.
    [view routeCapturedKey:Flags(58,NSEventModifierFlagControl|NSEventModifierFlagOption)];
    [view routeCapturedKey:Flags(58,NSEventModifierFlagControl)];
    [view recaptureOnReleaseTap:Flags(59,0)];
    NSCAssert(!view.inputCaptured&&window.firstResponder!=view,@"Explicit Ctrl+Opt release clears firstResponder");
    [NSNotificationCenter.defaultCenter postNotificationName:NSWindowDidBecomeKeyNotification object:window];
    [NSNotificationCenter.defaultCenter postNotificationName:NSApplicationDidBecomeActiveNotification object:NSApp];
    NSCAssert(!view.inputCaptured,@"Focus return after explicit Ctrl+Opt release must not silently recapture");
    printf("Host physical keyboard: %s\n",VIMHostKeyboardLayout().UTF8String);
    puts("PASS: modifiers, shortcut/focus release, relative mouse lifecycle, ISO/JIS language and punctuation keys, keypad and F13-F20; no host input injection");
    return 0;
}}
