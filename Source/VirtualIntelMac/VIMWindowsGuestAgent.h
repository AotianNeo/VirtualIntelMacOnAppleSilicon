#import <AppKit/AppKit.h>
NS_ASSUME_NONNULL_BEGIN

/// Main-thread owned controller for the Windows Guest Agent over QEMU isa-serial COM2.
@interface VIMWindowsGuestAgent : NSObject
@property(nonatomic, readonly, getter=isConnected) BOOL connected;
@property(nonatomic, readonly, copy) NSArray<NSString *> *guestIPAddresses;
@property(nonatomic, readonly, copy, nullable) NSString *mountedDrive;
@property(nonatomic, readonly, copy, nullable) NSString *guestOS;
@property(nonatomic, readonly, copy, nullable) NSString *guestUser;
@property(nonatomic, readonly, copy, nullable) NSString *guestHostname;
@property(nonatomic, copy, nullable) BOOL (^exchangeAllowed)(void);
@property(nonatomic, copy, nullable) void (^statusDidChange)(void);

- (BOOL)startWithSocketPath:(NSString *)path error:(NSError **)error;
- (void)stop;

- (void)requestShutdownWithCompletion:(void (^)(NSError *_Nullable error))completion;
- (void)syncSharedFoldersURL:(nullable NSString *)url enabled:(BOOL)enabled completion:(void (^_Nullable)(BOOL ok, NSString *_Nullable errorMessage))completion;
- (void)sendDroppedFiles:(NSArray<NSDictionary *> *)files
                 baseURL:(NSString *)baseURL
                  dropID:(NSString *)dropID
              completion:(void (^)(BOOL ok, NSArray<NSString *> *_Nullable saved, NSString *_Nullable errorMessage))completion;
- (void)sendDroppedFileInline:(NSData *)data
                 relativePath:(NSString *)relativePath
                       dropID:(NSString *)dropID
                   completion:(void (^)(BOOL ok, NSArray<NSString *> *_Nullable saved, NSString *_Nullable errorMessage))completion;

/// Diagnostic/testing helper: pushes explicit text or PNG to guest clipboard.
- (BOOL)sendClipboardText:(nullable NSString *)text orPNGData:(nullable NSData *)pngData;
- (NSDictionary<NSString *, id> *)diagnosticState;
@end

NS_ASSUME_NONNULL_END
