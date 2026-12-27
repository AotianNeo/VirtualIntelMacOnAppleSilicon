#import <Foundation/Foundation.h>
#import "VIMD3DMetalManager.h"

NS_ASSUME_NONNULL_BEGIN

extern NSErrorDomain const VIMD3DMetalPartialZipErrorDomain;
extern NSString *const VIMD3DMetalCrossOverAppcastURLString;

typedef NS_ERROR_ENUM(VIMD3DMetalPartialZipErrorDomain, VIMD3DMetalPartialZipErrorCode) {
    VIMD3DMetalPartialZipErrorInvalidURL = 100,
    VIMD3DMetalPartialZipErrorHTTPStatus = 101,
    VIMD3DMetalPartialZipErrorRangeNotSupported = 102,
    VIMD3DMetalPartialZipErrorETagMismatch = 103,
    VIMD3DMetalPartialZipErrorInvalidContentRange = 104,
    VIMD3DMetalPartialZipErrorCorruptZip = 105,
    VIMD3DMetalPartialZipErrorNoFrameworkFound = 106,
    VIMD3DMetalPartialZipErrorIncompatibleFramework = 107,
    VIMD3DMetalPartialZipErrorSecurityViolation = 108,
    VIMD3DMetalPartialZipErrorCRCMismatch = 109,
    VIMD3DMetalPartialZipErrorDecompressionFailed = 110,
    VIMD3DMetalPartialZipErrorValidationFailed = 111,
    VIMD3DMetalPartialZipErrorCancelled = 112,
    VIMD3DMetalPartialZipErrorAppcastParseFailed = 113,
};

@interface VIMD3DMetalAppcastEntry : NSObject
@property(nonatomic, copy, readonly) NSString *title;
@property(nonatomic, copy, readonly, nullable) NSString *version;
@property(nonatomic, copy, readonly, nullable) NSString *shortVersion;
@property(nonatomic, strong, readonly) NSURL *enclosureURL;
@property(nonatomic, readonly) uint64_t expectedLength;
@end

@interface VIMD3DMetalPartialZipCandidate : NSObject
@property(nonatomic, copy, readonly) NSString *frameworkPrefix;
@property(nonatomic, copy, readonly, nullable) NSString *shortVersion;
@property(nonatomic, copy, readonly, nullable) NSString *bundleVersion;
@property(nonatomic, copy, readonly) NSString *displayVersion;
@property(nonatomic, readonly) BOOL hasARM64;
@property(nonatomic, readonly) BOOL hasX86_64;
@property(nonatomic, readonly) uint64_t sourceVersionDecimal;
@property(nonatomic, copy, readonly, nullable) NSString *sourceVersionDisplay;
@property(nonatomic, readonly) BOOL hasMinOS;
@property(nonatomic, copy, readonly, nullable) NSString *requiredMinOSString;
@property(nonatomic, readonly) BOOL compatible;
@property(nonatomic, copy, readonly, nullable) NSString *rejectionReason;
@property(nonatomic, readonly) NSUInteger entryCount;
@property(nonatomic, readonly) uint64_t compressedBytes;
@property(nonatomic, readonly) uint64_t uncompressedBytes;
@end

@interface VIMD3DMetalPartialZipProbeResult : NSObject
@property(nonatomic, strong, readonly) NSURL *sourceURL;
@property(nonatomic, readonly) uint64_t archiveSize;
@property(nonatomic, readonly) uint64_t bytesTransferred;
@property(nonatomic, readonly) NSUInteger httpRequestCount;
@property(nonatomic, copy, readonly) NSArray<VIMD3DMetalPartialZipCandidate *> *candidates;
@property(nonatomic, strong, readonly, nullable) VIMD3DMetalPartialZipCandidate *selectedCandidate;
@property(nonatomic, readonly) BOOL compatible;
@property(nonatomic, copy, readonly) NSString *summaryMessage;
@end

@interface VIMD3DMetalPartialZipResult : NSObject
@property(nonatomic, strong, readonly) VIMD3DMetalValidationResult *validation;
@property(nonatomic, strong, readonly) VIMD3DMetalPartialZipProbeResult *probe;
@property(nonatomic, copy, readonly) NSString *frameworkPath;
@property(nonatomic, readonly) uint64_t bytesTransferred;
@property(nonatomic, readonly) uint64_t archiveSize;
@property(nonatomic, readonly) NSUInteger httpRequestCount;
@property(nonatomic, readonly) NSUInteger extractedEntryCount;
@end

typedef void (^VIMD3DMetalPartialZipProgressBlock)(NSString *stage, double fraction, uint64_t bytesTransferred);

@interface VIMD3DMetalPartialZipDownloader : NSObject

/// Parses a Sparkle XML appcast (e.g. CrossOver cxmac.xml) and returns the latest .zip enclosure entry.
+ (nullable VIMD3DMetalAppcastEntry *)parseSparkleAppcastData:(NSData *)xmlData error:(NSError **)error;

/// Fetches and parses CrossOver's official Sparkle appcast (https://www.codeweavers.com/xml/versions/cxmac.xml).
+ (NSURLSessionDataTask *)fetchCrossOverAppcastCompletion:(void (^)(VIMD3DMetalAppcastEntry *_Nullable latest, NSError *_Nullable error))completion;

/// Fetches and parses an arbitrary Sparkle appcast URL.
+ (NSURLSessionDataTask *)fetchAppcastAtURL:(NSURL *)appcastURL
                                 completion:(void (^)(VIMD3DMetalAppcastEntry *_Nullable latest, NSError *_Nullable error))completion;

/// Runs ONLY the low-bandwidth Partial ZIP pre-flight probe (EOCD + CD + Info.plist + 64 KiB Mach-O header).
- (void)probeArchiveAtURL:(NSURL *)zipURL
                 progress:(nullable VIMD3DMetalPartialZipProgressBlock)progress
               completion:(void (^)(VIMD3DMetalPartialZipProbeResult *_Nullable probe, NSError *_Nullable error))completion;

/// Runs Partial ZIP pre-flight probe, coalesced Range extraction of D3DMetal.framework, full 5/5 validation,
/// and atomic install into destinationDirectory (defaults to VIMD3DMetalManager.managedRuntimeDirectoryURL).
- (void)downloadAndInstallFromURL:(NSURL *)zipURL
             destinationDirectory:(nullable NSURL *)destinationDirectory
                  persistDefaults:(BOOL)persistDefaults
                         progress:(nullable VIMD3DMetalPartialZipProgressBlock)progress
                       completion:(void (^)(VIMD3DMetalPartialZipResult *_Nullable result, NSError *_Nullable error))completion;

/// Cancels any in-flight probe or download immediately and cleans up temporary staging files.
- (void)cancel;

@end

NS_ASSUME_NONNULL_END
