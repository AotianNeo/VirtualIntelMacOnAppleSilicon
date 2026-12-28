#import <Cocoa/Cocoa.h>
@class VIMMachine;
@interface VIMLibraryViewController : NSViewController
@property(nonatomic, readonly) VIMMachine *selectedMachine;
@property(nonatomic, readonly) BOOL compact;
@property(nonatomic, readonly) NSString *arrangement;
+ (BOOL)hasActiveMoveOperation;
+ (BOOL)isMovingPackageURL:(NSURL *)URL;
+ (void)moveMachine:(VIMMachine *)machine fromWindow:(NSWindow *)window completion:(void (^)(BOOL moved, NSError *error))completion;
- (void)reloadLibrary;
- (void)showLibrary;
- (void)openExistingMac:(id)sender;
- (void)registerPackageURL:(NSURL *)URL;
- (void)setDensityFromMenu:(NSMenuItem *)sender;
- (void)arrangeFromMenu:(NSMenuItem *)sender;
- (void)moveSelectedMachine:(id)sender;
- (void)moveMachineAtURL:(NSURL *)URL fromWindow:(NSWindow *)window;
- (void)startSelectedMachineToBootMenu:(id)sender;
- (void)removeSelectedMachine:(id)sender;
- (IBAction)showSelectedPerformanceMonitor:(id)sender;
@end
