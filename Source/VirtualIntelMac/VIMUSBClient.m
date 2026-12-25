#import "VIMLocalization.h"
#import "VIMUSBClient.h"
#import "VIMPrivilegedConnection.h"
#import "VIMQMPConnection.h"
#import "../USBHelper/VIMUSBProtocol.h"
#import <ServiceManagement/ServiceManagement.h>
#import <Security/Authorization.h>
#import <Security/AuthorizationTags.h>
#import <IOKit/usb/IOUSBHostFamilyDefinitions.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>
#include <readpassphrase.h>

@interface VIMUSBClient ()
@property VIMPrivilegedConnection *connection;
@property NSMutableDictionary<NSString *,NSDictionary *> *sessions;
@property NSMutableDictionary<NSString *,NSString *> *retiringCharacters;
@property NSMutableSet<NSString *> *pendingIdentifiers;
@property NSMutableDictionary<NSString *,NSString *> *unresolvedCleanups;
@property NSMutableDictionary<NSString *,dispatch_source_t> *cleanupTimers;
@property BOOL prepared;
@property BOOL preparing;
@property BOOL stopped;
@end

static NSError *USBMachineStopped(void) {
    return VIMUSBError(VIMLocalized(@"usbclient.this-virtual-mac-has-stopped", @"This virtual machine has stopped."));
}

static NSError *USBMachinePausedError(void) {
    NSBundle *bundle=NSBundle.mainBundle;
    NSString *fallback=[bundle.preferredLocalizations.firstObject hasPrefix:@"zh"] ?
        @"请先恢复运行虚拟机，再连接 USB 设备。" :
        @"Resume this virtual machine before connecting a USB device.";
    return VIMUSBError([bundle localizedStringForKey:@"usbclient.resume-before-connecting-usb" value:fallback table:nil]);
}

static BOOL USBErrorIsQMPTransportUncertain(NSError *error) {
    return error && [error.domain isEqual:@"VirtualIntelMac.Control"] && error.code == 3;
}

static BOOL USBErrorMeansNotFound(NSError *error) {
    if(!error||USBErrorIsQMPTransportUncertain(error))return NO;
    NSString *desc=error.localizedDescription.lowercaseString?:@"";
    return [desc containsString:@"not found"]||[desc containsString:@"already gone"]||[desc containsString:@"no such device"];
}

static NSError *USBAttachmentError(void) {
    NSBundle *bundle=NSBundle.mainBundle;
    NSString *fallback=[bundle.preferredLocalizations.firstObject hasPrefix:@"zh"] ?
        @"USB设备无法连接到虚拟机的USB控制器。请重新插入设备后再试。" :
        @"The USB device could not attach to the virtual machine’s USB controller. Unplug the device, reconnect it, and try again.";
    return VIMUSBError([bundle localizedStringForKey:@"usbclient.guest-controller-attachment-failed" value:fallback table:nil]);
}

static NSError *USBCleanupPendingError(void) {
    NSBundle *bundle=NSBundle.mainBundle;
    NSString *fallback=[bundle.preferredLocalizations.firstObject hasPrefix:@"zh"] ?
        @"该 USB 设备上一次连接的清理尚未完成，请稍后再试。" :
        @"Cleanup for this USB device’s previous connection is still finishing. Try again in a moment.";
    return VIMUSBError([bundle localizedStringForKey:@"usbclient.previous-cleanup-pending" value:fallback table:nil]);
}

static NSArray<NSString *> *USBRootPorts(NSString *bus,BOOL xhciOnly,BOOL superSpeed) {
    if([bus isEqual:@"usb.0"])return @[@"1",@"2",@"3",@"4",@"5",@"6"];
    // QEMU registers MAX(p2,p3) shared USBPort paths, not p2+p3.
    // The default is four. Windows' xHCI-only profile sets both to eight,
    // where ports 1-3 hold HID and ports 4-6 hold AdditionalMedia slots 1-3
    // (VIMImageSlots.h). Prefer free ports 8 and 7 first for all speeds so
    // USB passthrough avoids colliding with image slots.
    if(!xhciOnly)return @[@"1",@"2",@"3",@"4"];
    (void)superSpeed;
    return @[@"8",@"7",@"6",@"5",@"4",@"3",@"2",@"1"];
}

static void InstallUSBHelper(BOOL terminal,void (^completion)(NSError *)) {
    // Standard Authorization Services owns both authentication and installation.
    // The development-only terminal path never stores a password or passes one
    // in argv/environment. Production uses the normal macOS administrator UI.
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
        AuthorizationRef authorization=NULL;OSStatus status=AuthorizationCreate(NULL,kAuthorizationEmptyEnvironment,kAuthorizationFlagDefaults,&authorization);
        AuthorizationItem right={kSMRightBlessPrivilegedHelper,0,NULL,0};AuthorizationRights rights={1,&right};
        char password[1024]={0};const char *user=NSUserName().UTF8String;
        AuthorizationItem items[]={{kAuthorizationEnvironmentUsername,strlen(user),(void *)user,0},
            {kAuthorizationEnvironmentPassword,0,password,0}};
        AuthorizationEnvironment environment={2,items};
        if(!status&&terminal&&!readpassphrase("Administrator password for USB helper: ",password,sizeof(password),RPP_ECHO_OFF|RPP_REQUIRE_TTY))status=errAuthorizationCanceled;
        items[1].valueLength=strlen(password);
        if(!status)status=AuthorizationCopyRights(authorization,&rights,terminal?&environment:kAuthorizationEmptyEnvironment,
            kAuthorizationFlagExtendRights|kAuthorizationFlagPreAuthorize|(terminal?0:kAuthorizationFlagInteractionAllowed),NULL);
        memset_s(password,sizeof(password),0,sizeof(password));
        CFErrorRef blessError=NULL;BOOL blessed=NO;
        if(!status)blessed=SMJobBless(kSMDomainSystemLaunchd,(__bridge CFStringRef)VIM_USB_SERVICE,authorization,&blessError);
        if(authorization)AuthorizationFree(authorization,kAuthorizationFlagDestroyRights);
        NSError *failure=CFBridgingRelease(blessError);
        if(status||!blessed)failure=failure?:[NSError errorWithDomain:NSOSStatusErrorDomain code:status userInfo:@{NSLocalizedDescriptionKey:
            status==errAuthorizationCanceled?VIMLocalized(@"usbclient.usb-helper-setup-was-cancelled", @"USB helper setup was cancelled."):VIMLocalized(@"usbclient.the-usb-helper-couldn-t-be-installed-approve-administrator-access", @"The USB helper couldn’t be installed. Approve administrator access to connect USB devices; the virtual machine itself does not need administrator access.")}];
        dispatch_async(dispatch_get_main_queue(),^{completion(failure);});
    });
}

@implementation VIMUSBClient
- (instancetype)init {if((self=[super init])){_sessions=[NSMutableDictionary new];_retiringCharacters=[NSMutableDictionary new];_pendingIdentifiers=[NSMutableSet new];_unresolvedCleanups=[NSMutableDictionary new];_cleanupTimers=[NSMutableDictionary new];}return self;}
- (void)openConnection {
    [self.connection invalidate];
    NSString *requirement=NSBundle.mainBundle.infoDictionary[@"SMPrivilegedExecutables"][VIM_USB_SERVICE];
    VIMPrivilegedConnection *connection=[[VIMPrivilegedConnection alloc] initWithMachServiceName:VIM_USB_SERVICE requirement:requirement];
    __weak VIMUSBClient *weakSelf=self;
    connection.invalidationHandler=^{dispatch_async(dispatch_get_main_queue(),^{weakSelf.prepared=NO;});};
    self.connection=connection;[connection resume];
}
- (void)checkWithCompletion:(void (^)(BOOL valid))completion {
    __block BOOL answered=NO;
    void (^finish)(BOOL)=^(BOOL valid){dispatch_async(dispatch_get_main_queue(),^{if(answered)return;answered=YES;completion(valid);});};
    id<VIMUSBHelperProtocol> proxy=[self.connection remoteObjectProxyWithErrorHandler:^(NSError *error){finish(NO);}];
    [proxy statusWithReply:^(NSDictionary *status){finish([status[@"Protocol"] isEqual:@(VIM_USB_PROTOCOL)]&&
        [status[@"SourceHash"] isEqual:NSBundle.mainBundle.infoDictionary[@"VIMUSBHelperSourceHash"]]);}];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,5*NSEC_PER_SEC),dispatch_get_main_queue(),^{if(!answered){answered=YES;completion(NO);}});
}
+ (void)authorizeUsingTerminalWithCompletion:(void (^)(NSError *))completion {
    if(!NSBundle.mainBundle.infoDictionary[@"VIMUSBHelperSourceHash"]){completion(VIMUSBError(VIMLocalized(@"usbclient.build-the-complete-app-with-its-usb-helper-before-authorizing", @"Build the complete app with its USB helper before authorizing it.")));return;}
    InstallUSBHelper(YES,completion);
}
- (void)prepareWithCompletion:(void (^)(NSError *))completion {
    if(self.stopped){completion(USBMachineStopped());return;}
    if(self.prepared){completion(nil);return;}
    if(self.preparing){completion(VIMUSBError(VIMLocalized(@"usbclient.usb-helper-setup-is-already-in-progress", @"USB helper setup is already in progress.")));return;}
    if(!NSBundle.mainBundle.infoDictionary[@"VIMUSBHelperSourceHash"]){completion(VIMUSBError(VIMLocalized(@"usbclient.this-development-build-does-not-include-usb-capture-open-the", @"This development build does not include USB capture. Open the complete Virtual Aero Glass app.")));return;}
    self.preparing=YES;[self openConnection];
    [self checkWithCompletion:^(BOOL valid){
        if(valid){self.preparing=NO;self.prepared=YES;completion(nil);return;}
        InstallUSBHelper(NO,^(NSError *failure){
            if(failure){self.preparing=NO;completion(failure);return;}
            [self openConnection];[self checkWithCompletion:^(BOOL ready){self.preparing=NO;self.prepared=ready;completion(ready?nil:VIMUSBError(VIMLocalized(@"usbclient.the-usb-helper-did-not-become-available-try-connecting-the", @"The USB helper did not become available. Try connecting the device again.")));}];
        });
    }];
}
- (void)checkStorageInterface:(NSDictionary *)identity inUserSession:(BOOL)userSession completion:(void (^)(NSDictionary *,NSError *))completion {
    [self prepareWithCompletion:^(NSError *failure){
        if(failure){completion(nil,failure);return;}
        id<VIMUSBHelperProtocol> proxy=[self.connection remoteObjectProxyWithErrorHandler:^(NSError *error){
            dispatch_async(dispatch_get_main_queue(),^{completion(nil,error);});}];
        [proxy checkStorageInterface:identity inUserSession:userSession reply:^(NSDictionary *result,NSError *error){
            dispatch_async(dispatch_get_main_queue(),^{completion(result,error);});}];
    }];
}
- (void)tryUSBPorts:(NSArray<NSString *> *)ports index:(NSUInteger)index arguments:(NSDictionary *)arguments
            control:(VIMQMPConnection *)control onAttempt:(void (^)(void))onAttempt completion:(void (^)(NSError *))completion {
    if(self.stopped){completion(USBMachineStopped());return;}
    // Without an explicit port, QEMU can insert a USB 1 hub at the last root port.
    NSMutableDictionary *request=[arguments mutableCopy];
    request[@"port"]=ports[index];
    if(onAttempt)onAttempt();
    [control execute:@"device_add" arguments:request completion:^(id value,NSError *error){
        if(![error.localizedDescription containsString:@"not found (in use?)"]){completion(error);return;}
        if(index+1<ports.count){
            [self tryUSBPorts:ports index:index+1 arguments:arguments control:control onAttempt:onAttempt completion:completion];
            return;
        }
        completion(VIMUSBError(VIMLocalized(@"discimage.this-virtual-mac-s-usb-ports-are-in-use-disconnect", @"This virtual machine’s USB ports are in use. Disconnect another image or USB device, then try again.")));
    }];
}
- (void)waitForAttachment:(NSString *)identifier control:(VIMQMPConnection *)control completion:(void (^)(NSError *))completion {
    // usb-redir realizes detached. Its asynchronous protocol handshake can
    // reject the device after device_add has already returned success.
    NSDictionary *query=@{@"path":[@"/machine/peripheral/" stringByAppendingString:identifier],@"property":@"attached"};
    NSTimeInterval deadline=NSProcessInfo.processInfo.systemUptime+3.0;
    dispatch_source_t timer=dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER,0,0,dispatch_get_main_queue());
    __block BOOL pending=NO;
    dispatch_source_set_timer(timer,DISPATCH_TIME_NOW,100*NSEC_PER_MSEC,0);
    dispatch_source_set_event_handler(timer,^{
        // Bound even a stalled QMP request and never queue overlapping polls.
        if(self.stopped||NSProcessInfo.processInfo.systemUptime>=deadline){
            dispatch_source_cancel(timer);
            completion(self.stopped?USBMachineStopped():USBAttachmentError());
            return;
        }
        if(pending)return;
        pending=YES;
        [control execute:@"qom-get" arguments:query completion:^(id attached,NSError *error){
            pending=NO;
            if(dispatch_source_testcancel(timer))return;
            BOOL expired=NSProcessInfo.processInfo.systemUptime>=deadline;
            if(!self.stopped&&!expired&&!error&&attached==(__bridge id)kCFBooleanFalse)return;
            dispatch_source_cancel(timer);
            if(self.stopped)completion(USBMachineStopped());
            else if(expired||error||attached!=(__bridge id)kCFBooleanTrue)completion(USBAttachmentError());
            else completion(nil);
        }];
    });
    dispatch_resume(timer);
}
- (void)verifyGuestRunningWithControl:(VIMQMPConnection *)control completion:(void (^)(NSError *))completion {
    if(self.stopped){completion(USBMachineStopped());return;}
    if(!control){completion(VIMUSBError(VIMLocalized(@"usbclient.usb-capture-is-not-ready", @"USB capture is not ready.")));return;}
    [control execute:@"query-status" arguments:@{} completion:^(id status,NSError *statusError){
        if(self.stopped){completion(USBMachineStopped());return;}
        if(statusError){completion(statusError);return;}
        if([status isKindOfClass:NSDictionary.class]) {
            NSNumber *running=status[@"running"];
            NSString *runState=[status[@"status"] isKindOfClass:NSString.class]?status[@"status"]:nil;
            if((running&&![running boolValue])||(runState.length&&![runState isEqual:@"running"])) {
                completion(USBMachinePausedError());
                return;
            }
        }
        completion(nil);
    }];
}
- (void)finishUnresolvedCleanupForIdentifier:(NSString *)identifier {
    dispatch_source_t timer=self.cleanupTimers[identifier];
    if(timer){dispatch_source_cancel(timer);[self.cleanupTimers removeObjectForKey:identifier];}
    [self.unresolvedCleanups removeObjectForKey:identifier];
}
- (void)scheduleCleanupReconciliationForIdentifier:(NSString *)identifier character:(NSString *)character control:(VIMQMPConnection *)control {
    if(self.stopped)return;
    self.unresolvedCleanups[identifier]=character;
    if(self.cleanupTimers[identifier])return;
    dispatch_source_t timer=dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER,0,0,dispatch_get_main_queue());
    self.cleanupTimers[identifier]=timer;
    __block BOOL inFlight=NO;
    NSDictionary *ownerQuery=@{@"path":[@"/machine/peripheral/" stringByAppendingString:identifier],@"property":@"chardev"};
    dispatch_source_set_timer(timer,dispatch_time(DISPATCH_TIME_NOW,500*NSEC_PER_MSEC),500*NSEC_PER_MSEC,0);
    dispatch_source_set_event_handler(timer,^{
        if(self.stopped){[self finishUnresolvedCleanupForIdentifier:identifier];return;}
        if(inFlight)return;
        inFlight=YES;
        void (^removeCharacter)(void)=^{
            [control execute:@"chardev-remove" arguments:@{@"id":character} completion:^(id ignored,NSError *rmError){
                inFlight=NO;
                if(self.stopped){[self finishUnresolvedCleanupForIdentifier:identifier];return;}
                if(rmError&&!USBErrorMeansNotFound(rmError))return;
                [self finishUnresolvedCleanupForIdentifier:identifier];
            }];
        };
        [control execute:@"qom-get" arguments:ownerQuery completion:^(id owner,NSError *queryError){
            if(self.stopped){inFlight=NO;[self finishUnresolvedCleanupForIdentifier:identifier];return;}
            if(queryError&&!USBErrorMeansNotFound(queryError)){inFlight=NO;return;}
            if(!queryError&&[owner isKindOfClass:NSString.class]&&[owner isEqual:character]) {
                [control execute:@"device_del" arguments:@{@"id":identifier} completion:^(id ignored,NSError *delError){
                    if(self.stopped){inFlight=NO;[self finishUnresolvedCleanupForIdentifier:identifier];return;}
                    if(delError&&!USBErrorMeansNotFound(delError)){inFlight=NO;return;}
                    removeCharacter();
                }];
                return;
            }
            removeCharacter();
        }];
    });
    dispatch_resume(timer);
}
- (void)connectDevice:(NSDictionary *)device processID:(pid_t)pid directory:(NSString *)directory control:(VIMQMPConnection *)control completion:(void (^)(NSError *))completion {
    if(!self.prepared||self.stopped){completion(VIMUSBError(VIMLocalized(@"usbclient.usb-capture-is-not-ready", @"USB capture is not ready.")));return;}
    NSString *identifier=device[@"Identifier"],*character=[NSString stringWithFormat:@"char-%@-%@",identifier,NSUUID.UUID.UUIDString];
    if(self.unresolvedCleanups[identifier]){completion(USBCleanupPendingError());return;}
    if(self.sessions[identifier]||[self.pendingIdentifiers containsObject:identifier]){completion(VIMUSBError(VIMLocalized(@"usbclient.this-usb-device-is-already-connected", @"This USB device is already connected.")));return;}
    NSString *path=[directory stringByAppendingPathComponent:[NSString stringWithFormat:@"usb-%@",NSUUID.UUID.UUIDString]];
    struct sockaddr_un address={0};address.sun_family=AF_UNIX;
    if([path lengthOfBytesUsingEncoding:NSUTF8StringEncoding]>=sizeof(address.sun_path)){completion(VIMUSBError(VIMLocalized(@"usbclient.the-usb-connection-path-is-too-long", @"The USB connection path is too long.")));return;}
    [self.pendingIdentifiers addObject:identifier];
    // QEMU declines usbredir input and stalls virtual-clock attach while paused;
    // reject before opening the helper capture session or unmounting host volumes.
    [self verifyGuestRunningWithControl:control completion:^(NSError *statusError){
        if(statusError){[self.pendingIdentifiers removeObject:identifier];completion(statusError);return;}
        struct sockaddr_un sockAddress={0};sockAddress.sun_family=AF_UNIX;
        strlcpy(sockAddress.sun_path,path.fileSystemRepresentation,sizeof(sockAddress.sun_path));
        int fd=socket(AF_UNIX,SOCK_STREAM,0);
        if(fd<0||bind(fd,(struct sockaddr *)&sockAddress,sizeof(sockAddress))||chmod(path.fileSystemRepresentation,0600)||listen(fd,1)) {
            if(fd>=0)close(fd);unlink(path.fileSystemRepresentation);
            [self.pendingIdentifiers removeObject:identifier];
            completion(VIMUSBError(VIMLocalized(@"usbclient.the-local-usb-connection-could-not-be-created", @"The local USB connection could not be created.")));return;
        }
        fcntl(fd,F_SETFD,FD_CLOEXEC);
        NSFileHandle *listener=[[NSFileHandle alloc] initWithFileDescriptor:fd closeOnDealloc:YES];
        __block BOOL completed=NO,chardevAdded=NO,deviceAdded=NO,deviceUncertain=NO;__block NSString *rootSession=nil;
        void (^finalizeFailure)(NSError *)=^(NSError *error){
            id<VIMUSBHelperProtocol> cleanup=[self.connection remoteObjectProxyWithErrorHandler:^(NSError *ignored){}];
            if(rootSession)[cleanup endSession:rootSession reply:^{}];
            [self.sessions removeObjectForKey:identifier];
            [self.pendingIdentifiers removeObject:identifier];
            completion(error);
        };
        void (^finish)(NSError *)=^(NSError *error){
            if(completed)return;completed=YES;
            [listener closeAndReturnError:NULL];unlink(path.fileSystemRepresentation);
            if(!error) {
                [self.pendingIdentifiers removeObject:identifier];
                completion(nil);
                return;
            }
            void (^removeCharacterAndFinish)(NSError *)=^(NSError *originalError){
                if(!chardevAdded){finalizeFailure(originalError);return;}
                [control execute:@"chardev-remove" arguments:@{@"id":character} completion:^(id ignored,NSError *rmError){
                    if(!self.stopped&&rmError&&!USBErrorMeansNotFound(rmError))
                        [self scheduleCleanupReconciliationForIdentifier:identifier character:character control:control];
                    finalizeFailure(originalError);
                }];
            };
            if(deviceAdded) {
                // USB unplug is synchronous on QEMU's USB bus. Delete the device
                // before removing the chardev; retain deferred reconciliation if
                // either step times out or fails without confirming absence.
                [control execute:@"device_del" arguments:@{@"id":identifier} completion:^(id ignored,NSError *delError){
                    if(!self.stopped&&delError&&!USBErrorMeansNotFound(delError)) {
                        [self scheduleCleanupReconciliationForIdentifier:identifier character:character control:control];
                        finalizeFailure(error);
                        return;
                    }
                    removeCharacterAndFinish(error);
                }];
                return;
            }
            if(deviceUncertain&&!self.stopped) {
                // If device_add timed out or raced with teardown, reconcile QOM
                // ownership via the unique chardev ID before deleting the device.
                NSDictionary *ownerQuery=@{@"path":[@"/machine/peripheral/" stringByAppendingString:identifier],@"property":@"chardev"};
                [control execute:@"qom-get" arguments:ownerQuery completion:^(id owner,NSError *queryError){
                    if(self.stopped){finalizeFailure(error);return;}
                    if(queryError&&!USBErrorMeansNotFound(queryError)) {
                        // Ownership is still unknown after consecutive timeouts or
                        // transient QMP errors: retain pending cleanup and retry.
                        [self scheduleCleanupReconciliationForIdentifier:identifier character:character control:control];
                        finalizeFailure(error);
                        return;
                    }
                    if(!queryError&&[owner isKindOfClass:NSString.class]&&[owner isEqual:character]) {
                        [control execute:@"device_del" arguments:@{@"id":identifier} completion:^(id ignored,NSError *delError){
                            if(!self.stopped&&delError&&!USBErrorMeansNotFound(delError)) {
                                [self scheduleCleanupReconciliationForIdentifier:identifier character:character control:control];
                                finalizeFailure(error);
                                return;
                            }
                            removeCharacterAndFinish(error);
                        }];
                        return;
                    }
                    removeCharacterAndFinish(error);
                }];
                return;
            }
            removeCharacterAndFinish(error);
        };
        id<VIMUSBHelperProtocol> proxy=[self.connection remoteObjectProxyWithErrorHandler:^(NSError *error){dispatch_async(dispatch_get_main_queue(),^{finish(error);});}];
        [proxy beginDevice:@{@"LocationID":device[@"LocationID"],@"VendorID":device[@"VendorID"],@"ProductID":device[@"ProductID"],
            @"TraceStorageMetadata":@([NSProcessInfo.processInfo.arguments containsObject:@"--trace-usb-storage"])}
            listener:listener processID:@(pid) reply:^(NSString *sessionID,NSError *failure){dispatch_async(dispatch_get_main_queue(),^{
            rootSession=sessionID;
            if(failure||self.stopped){finish(failure?:USBMachineStopped());return;}
            self.sessions[identifier]=@{@"RootID":sessionID,@"Character":character,@"Path":path};
            [control execute:@"chardev-add" arguments:@{@"id":character,@"backend":@{@"type":@"socket",@"data":@{
                @"addr":@{@"type":@"unix",@"data":@{@"path":path}},@"server":@NO}}} completion:^(id result,NSError *error){
                if(error){
                    if(USBErrorIsQMPTransportUncertain(error))chardevAdded=YES;
                    [proxy statusWithReply:^(NSDictionary *status){dispatch_async(dispatch_get_main_queue(),^{
                        finish([status[@"LastConnectionError"] isKindOfClass:NSString.class]?VIMUSBError(status[@"LastConnectionError"]):error);
                    });}];return;
                }
                chardevAdded=YES;
                [proxy waitForCapture:sessionID reply:^(NSError *captureError){dispatch_async(dispatch_get_main_queue(),^{
                    if(captureError||self.stopped){finish(captureError?:USBMachineStopped());return;}
                    // v1 storage compatibility keeps a device's existing BOT
                    // alternate instead of entering the unreliable UAS path.
                    unsigned int speed=[device[@"ConnectionSpeed"] unsignedIntValue];
                    BOOL compatibility=[device[@"StorageInterface"] boolValue]&&speed>=kIOUSBHostConnectionSpeedSuper;
                    // Preserve SuperSpeed where the guest has xHCI. On earlier
                    // guests, usb-redir adapts the physical BOT packet boundary.
                    // Windows Vista/7 ship inbox EHCI+UHCI drivers (no inbox xHCI);
                    // useUSB2Only routes all speeds to usb.0, whose ICH9 UHCI
                    // companions handle Low/Full-Speed devices alongside EHCI.
                    // Windows 8+/10/11 expose only qemu-xhci (no usb.0 bus);
                    // useXHCIOnly routes all speeds (incl. USB 2.0) to xhci.0.
                    BOOL highSpeed=self.useUSB2Only||speed==kIOUSBHostConnectionSpeedHigh||(compatibility&&self.useUSB2Storage);
                    NSString *bus=self.useXHCIOnly?@"xhci.0":(highSpeed?@"usb.0":@"xhci.0");
                    NSArray *ports=USBRootPorts(bus,self.useXHCIOnly,speed>=kIOUSBHostConnectionSpeedSuper);
                    NSDictionary *arguments=@{@"driver":@"usb-redir",@"id":identifier,@"bus":bus,@"chardev":character,@"bulk-only":@(compatibility)};
                    [self tryUSBPorts:ports index:0 arguments:arguments control:control onAttempt:^{deviceUncertain=YES;} completion:^(NSError *addError){
                        if(addError){
                            if(!USBErrorIsQMPTransportUncertain(addError)&&!self.stopped)deviceUncertain=NO;
                            finish(addError);
                            return;
                        }
                        deviceAdded=YES;
                        deviceUncertain=NO;
                        [self waitForAttachment:identifier control:control completion:finish];
                    }];
                });}];
            }];
        });}];
    }];
}
- (void)disconnectDevice:(NSString *)identifier control:(VIMQMPConnection *)control completion:(void (^)(NSError *))completion {
    NSDictionary *session=self.sessions[identifier];
    if(!session){completion(VIMUSBError(VIMLocalized(@"usbclient.this-usb-connection-has-already-ended", @"This USB connection has already ended.")));return;}
    self.retiringCharacters[identifier]=session[@"Character"];
    [control execute:@"device_del" arguments:@{@"id":identifier} completion:^(id result,NSError *error){
        if(error){[self.retiringCharacters removeObjectForKey:identifier];completion(error);return;}
        id<VIMUSBHelperProtocol> proxy=[self.connection remoteObjectProxyWithErrorHandler:^(NSError *failure){}];
        [proxy endSession:session[@"RootID"] reply:^{}];
        [self.sessions removeObjectForKey:identifier];unlink([session[@"Path"] fileSystemRepresentation]);
        completion(nil);
    }];
}
- (void)deviceWasDeleted:(NSString *)identifier control:(VIMQMPConnection *)control {
    if(!identifier.length)return; // DEVICE_DELETED can describe an anonymous device.
    NSString *character=self.retiringCharacters[identifier];if(!character)return;
    [self.retiringCharacters removeObjectForKey:identifier];
    [control execute:@"chardev-remove" arguments:@{@"id":character} completion:^(id ignored,NSError *error){}];
}
- (void)stop {
    self.stopped=YES;self.prepared=NO;
    [self.connection invalidate];self.connection=nil;
    for(dispatch_source_t timer in self.cleanupTimers.allValues)dispatch_source_cancel(timer);
    [self.cleanupTimers removeAllObjects];
    [self.unresolvedCleanups removeAllObjects];
    for(NSDictionary *session in self.sessions.allValues)unlink([session[@"Path"] fileSystemRepresentation]);
    [self.sessions removeAllObjects];
    [self.retiringCharacters removeAllObjects];
    [self.pendingIdentifiers removeAllObjects];
}
- (void)dealloc {[_connection invalidate];}
@end
