#import <Foundation/Foundation.h>

#define VIM_USB_SERVICE @"com.mac.virtualintelmac.usb-helper"
#define VIM_USB_PROTOCOL 2

/// No paths, commands, disk operations or executable uploads cross this API.
/// The helper accepts only a listening Unix socket and an exact external USB
/// identity. It authenticates both the app and its unprivileged QEMU child.
@protocol VIMUSBHelperProtocol
- (void)statusWithReply:(void (^)(NSDictionary *status))reply;
/// Read-only development diagnosis; never claims, captures or transfers USB data.
- (void)checkStorageInterface:(NSDictionary *)identity inUserSession:(BOOL)userSession
                        reply:(void (^)(NSDictionary *result,NSError *error))reply;
/// Supply LocationID, VendorID and ProductID, plus SerialNumber when available
/// or RegistryEntryID for the same attachment. Start a new session for each
/// QEMU child. During paused startup, confirm capture and QEMU attachment
/// before allowing firmware to run.
- (void)beginDevice:(NSDictionary *)identity listener:(NSFileHandle *)listener
          processID:(NSNumber *)processID reply:(void (^)(NSString *sessionID,NSError *error))reply;
- (void)waitForCapture:(NSString *)sessionID reply:(void (^)(NSError *error))reply;
- (void)endSession:(NSString *)sessionID reply:(void (^)(void))reply;
@end

/// The client may retry with a fresh listener after ejecting the selected
/// device's volumes in the user's session. The helper never unmounts disks.
static const NSInteger VIMUSBErrorCodeMountedStorage = 3;

static inline NSError *VIMUSBErrorWithCode(NSInteger code,NSString *message) {
    return [NSError errorWithDomain:@"VirtualIntelMac.USB" code:code userInfo:@{NSLocalizedDescriptionKey:message}];
}

static inline NSError *VIMUSBError(NSString *message) {
    return VIMUSBErrorWithCode(1,message);
}
