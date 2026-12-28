#import <Foundation/Foundation.h>
@class VIMQMPConnection;
@interface VIMUSBClient : NSObject
@property BOOL useUSB2Storage;
@property BOOL useUSB2Only;
@property BOOL useXHCIOnly;
+ (void)authorizeUsingTerminalWithCompletion:(void (^)(NSError *error))completion;
- (void)prepareWithCompletion:(void (^)(NSError *error))completion;
- (void)checkStorageInterface:(NSDictionary *)identity inUserSession:(BOOL)userSession
                   completion:(void (^)(NSDictionary *result,NSError *error))completion;
- (void)verifyGuestRunningWithControl:(VIMQMPConnection *)control completion:(void (^)(NSError *error))completion;
- (void)connectDevice:(NSDictionary *)device processID:(pid_t)pid directory:(NSString *)directory
             control:(VIMQMPConnection *)control completion:(void (^)(NSError *error))completion;
- (NSDictionary *)prepareBootDevice:(NSDictionary *)device directory:(NSString *)directory
                      occupiedPorts:(NSDictionary<NSString *,NSSet<NSString *> *> *)occupiedPorts
                              error:(NSError **)error;
- (void)abortBootDevice:(NSDictionary *)prepared control:(VIMQMPConnection *)control
             completion:(void (^)(void))completion;
- (void)completeBootDevice:(NSDictionary *)prepared device:(NSDictionary *)device processID:(pid_t)pid
                   control:(VIMQMPConnection *)control completion:(void (^)(NSError *error))completion;
- (void)completeBootDevice:(NSDictionary *)prepared device:(NSDictionary *)device processID:(pid_t)pid
                   control:(VIMQMPConnection *)control
     releaseMountedStorage:(void (^)(void (^done)(NSError *error)))releaseMountedStorage
                completion:(void (^)(NSError *error))completion;
- (void)completeBootDevice:(NSDictionary *)prepared device:(NSDictionary *)device processID:(pid_t)pid
                   control:(VIMQMPConnection *)control
     releaseMountedStorage:(void (^)(void (^done)(NSError *error)))releaseMountedStorage
               shouldAbort:(BOOL (^)(void))shouldAbort
                completion:(void (^)(NSError *error))completion;
- (void)reconcileBootDevices:(NSArray<NSString *> *)identifiers control:(VIMQMPConnection *)control
                  completion:(void (^)(NSSet<NSString *> *droppedIdentifiers))completion;
- (void)reconcileBootDevices:(NSArray<NSString *> *)identifiers control:(VIMQMPConnection *)control
            resultCompletion:(void (^)(NSSet<NSString *> *droppedIdentifiers,BOOL transportUncertain))completion;
- (void)disconnectDevice:(NSString *)identifier control:(VIMQMPConnection *)control completion:(void (^)(NSError *error))completion;
- (void)deviceWasDeleted:(NSString *)identifier control:(VIMQMPConnection *)control;
- (void)stop;
@end
