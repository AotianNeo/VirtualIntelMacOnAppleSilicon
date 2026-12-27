#import <Cocoa/Cocoa.h>
#import "VIMD3DMetalManager.h"

NS_ASSUME_NONNULL_BEGIN

/// Watches ~/Downloads (or a custom directory) for newly completed Apple GPTK / Evaluation environment DMGs.
@interface VIMD3DMetalDownloadsWatcher : NSObject
@property(nonatomic, readonly) BOOL watching;
@property(nonatomic, strong, readonly) NSURL *directoryURL;
@property(nonatomic, copy, nullable) void (^onCandidateDMGDetected)(NSURL *dmgURL);

+ (NSURL *)defaultDownloadsDirectoryURL;
+ (BOOL)isCandidateGPTKDMGFileName:(NSString *)fileName;

- (instancetype)initWithDirectoryURL:(NSURL *)directoryURL;
- (BOOL)startWatchingWithError:(NSError **)error;
- (void)stopWatching;
@end

/// Built-in WKWebView + WKDownloadDelegate downloader for Apple Developer's official GPTK downloads.
@interface VIMD3DMetalAppleDownloader : NSWindowController

+ (NSURL *)evaluationEnvironmentSearchURL;
+ (NSURL *)gamePortingToolkitSearchURL;

/// Presents the built-in Apple Developer download sheet/panel. On download completion, automatically
/// validates & imports D3DMetal.framework (including nested DMGs) and deletes the temporary DMG.
+ (instancetype)presentFromWindow:(nullable NSWindow *)parentWindow
                       completion:(void (^)(VIMD3DMetalValidationResult *_Nullable result, NSError *_Nullable error))completion;

- (void)cancelActiveDownload;
- (void)closeSheet:(nullable id)sender;

@end

NS_ASSUME_NONNULL_END
