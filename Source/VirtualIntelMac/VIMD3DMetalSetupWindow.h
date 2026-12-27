#import <Cocoa/Cocoa.h>

NS_ASSUME_NONNULL_BEGIN

@interface VIMD3DMetalSetupWindow : NSWindowController
+ (void)showFromWindow:(nullable NSWindow *)parentWindow;
+ (void)showFromWindow:(nullable NSWindow *)parentWindow completion:(nullable void (^)(void))completion;
@end

NS_ASSUME_NONNULL_END
