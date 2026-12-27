#import "VIMRefreshPreview.h"
@import QuartzCore;

static const CGFloat VIMPreviewHeight=100,VIMPreviewDiameter=60,VIMPreviewSpacing=42,VIMPreviewSpeed=420;

@interface VIMRefreshPreviewProxy : NSObject
@property(nonatomic, weak) VIMRefreshPreview *preview;
- (void)linkFired:(id)sender;
@end

@interface VIMRefreshPreview ()
@property CALayer *stage;
@property NSArray<CAShapeLayer *> *circles;
@property id link;
@property VIMRefreshPreviewProxy *proxy;
@property NSWindow *observedWindow;
@property CFTimeInterval start,due;
- (void)handleDisplayLink:(id)sender;
@end

@implementation VIMRefreshPreviewProxy
- (void)linkFired:(id)sender { [self.preview handleDisplayLink:sender]; }
@end

@implementation VIMRefreshPreview
- (instancetype)initWithFrame:(NSRect)frame {
    if((self=[super initWithFrame:frame])) {
        self.wantsLayer=YES;
        self.stage=[CALayer layer];self.stage.masksToBounds=YES;self.stage.cornerRadius=8;self.stage.backgroundColor=NSColor.blackColor.CGColor;
        NSMutableArray *circles=[NSMutableArray new];
        CGPathRef path=CGPathCreateWithEllipseInRect(CGRectMake(-VIMPreviewDiameter/2,-VIMPreviewDiameter/2,VIMPreviewDiameter,VIMPreviewDiameter),NULL);
        for(NSNumber *white in @[@1,@.45,@.22,@.1]) {
            CAShapeLayer *circle=[CAShapeLayer layer];circle.path=path;circle.fillColor=[NSColor colorWithSRGBRed:white.doubleValue green:white.doubleValue blue:white.doubleValue alpha:1].CGColor;
            [self.stage insertSublayer:circle atIndex:0];[circles addObject:circle];
        }
        CGPathRelease(path);self.circles=circles;[self.layer addSublayer:self.stage];
        self.proxy=[VIMRefreshPreviewProxy new];self.proxy.preview=self;
        self.accessibilityElement=YES;self.accessibilityRole=NSAccessibilityImageRole;
        [NSWorkspace.sharedWorkspace.notificationCenter addObserver:self selector:@selector(restart) name:NSWorkspaceAccessibilityDisplayOptionsDidChangeNotification object:nil];
    }return self;
}
- (void)dealloc {
    [self stopLink];
    if(_observedWindow)[NSNotificationCenter.defaultCenter removeObserver:self name:nil object:_observedWindow];
    [NSWorkspace.sharedWorkspace.notificationCenter removeObserver:self];
}
- (void)stopLink {
    if([self.link isKindOfClass:NSTimer.class])[(NSTimer *)self.link invalidate];
    else if(self.link)[self.link invalidate];
    self.link=nil;self.start=self.due=0;
}
- (NSSize)intrinsicContentSize {return NSMakeSize(NSViewNoIntrinsicMetric,VIMPreviewHeight);}
- (void)layout {
    [super layout];
    [CATransaction begin];CATransaction.disableActions=YES;
    self.stage.frame=self.bounds;
    for(CAShapeLayer *circle in self.circles)circle.contentsScale=self.window.backingScaleFactor?:2;
    [CATransaction commit];
    if(!self.link)[self park];
}
- (void)park {
    BOOL still=NSWorkspace.sharedWorkspace.accessibilityDisplayShouldReduceMotion;
    [self placeCirclesAt:still?NSMidX(self.bounds)+VIMPreviewSpacing*1.5:-VIMPreviewDiameter];
}
- (void)placeCirclesAt:(CGFloat)x {
    [CATransaction begin];CATransaction.disableActions=YES;
    for(CAShapeLayer *circle in self.circles){circle.position=CGPointMake(x,NSMidY(self.bounds));x-=VIMPreviewSpacing;}
    [CATransaction commit];
}
- (void)windowWillClose:(NSNotification *)note { (void)note; [self stopLink]; }
- (void)windowDidChangeScreen:(NSNotification *)note {
    (void)note;
    if(self.screenChanged)self.screenChanged();
    [self restart];
}
- (void)windowVisibilityChanged:(NSNotification *)note {
    (void)note;
    BOOL visible=self.window&&self.window.visible&&((self.window.occlusionState&NSWindowOcclusionStateVisible)!=0);
    if(visible&&!self.link)[self restart];
    else if(!visible&&self.link)[self stopLink];
}
- (void)viewDidMoveToWindow {
    [super viewDidMoveToWindow];
    if(self.observedWindow!=self.window) {
        if(self.observedWindow)[NSNotificationCenter.defaultCenter removeObserver:self name:nil object:self.observedWindow];
        self.observedWindow=self.window;
        if(self.observedWindow) {
            [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(windowWillClose:) name:NSWindowWillCloseNotification object:self.observedWindow];
            [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(windowDidChangeScreen:) name:NSWindowDidChangeScreenNotification object:self.observedWindow];
            [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(windowDidChangeOcclusion:) name:NSWindowDidChangeOcclusionStateNotification object:self.observedWindow];
            [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(windowVisibilityChanged:) name:NSWindowDidBecomeKeyNotification object:self.observedWindow];
        }
    }
    [self restart];
}
- (void)windowDidChangeOcclusion:(NSNotification *)note { [self windowVisibilityChanged:note]; }
- (void)setRate:(NSInteger)rate {if(rate==_rate)return;_rate=rate;self.due=0;}
- (void)restart {
    [self stopLink];[self park];
    if(!self.window||!self.window.visible||NSWorkspace.sharedWorkspace.accessibilityDisplayShouldReduceMotion)return;
    if(@available(macOS 14.0,*)) {
        CADisplayLink *link=[self displayLinkWithTarget:self.proxy selector:@selector(linkFired:)];
        float rate=(float)VIMHostRefreshRate(self.window.screen);link.preferredFrameRateRange=CAFrameRateRangeMake(rate,rate,rate);
        [link addToRunLoop:NSRunLoop.mainRunLoop forMode:NSRunLoopCommonModes];self.link=link;
    } else {
        __weak VIMRefreshPreview *preview=self;
        NSTimer *timer=[NSTimer timerWithTimeInterval:1.0/VIMHostRefreshRate(self.window.screen) repeats:YES block:^(NSTimer *fired){[preview showFrameAt:CACurrentMediaTime() interval:fired.timeInterval];}];
        [NSRunLoop.mainRunLoop addTimer:timer forMode:NSRunLoopCommonModes];self.link=timer;
    }
}
- (void)handleDisplayLink:(id)sender {
    if(@available(macOS 14.0,*)) {
        CADisplayLink *link=sender;
        [self showFrameAt:link.targetTimestamp interval:link.targetTimestamp-link.timestamp];
    }
}
- (void)showFrameAt:(CFTimeInterval)now interval:(CFTimeInterval)interval {
    if(self.rate<=0||now+interval/2<self.due)return;
    CFTimeInterval step=1.0/self.rate;
    self.due=self.due+step>now?self.due+step:now+step;
    if(!self.start)self.start=now;
    CGFloat span=NSWidth(self.bounds)+VIMPreviewDiameter+VIMPreviewSpacing*(self.circles.count-1);
    [self placeCirclesAt:fmod((now-self.start)*VIMPreviewSpeed,span)-VIMPreviewDiameter/2];
}
@end
