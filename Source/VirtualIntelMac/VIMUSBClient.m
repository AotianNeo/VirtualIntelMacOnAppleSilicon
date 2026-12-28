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
@property NSMutableDictionary<NSString *,NSDictionary *> *preparedBootDevices;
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

static BOOL USBErrorMeansMountedStorage(NSError *error) {
    if(![error.domain isEqual:@"VirtualIntelMac.USB"])return NO;
    // Protocol 2 uses code 3 for a remount. Earlier protocol 2 builds used
    // code 1 for all failures, so only retry their exact storage diagnostic.
    return error.code==3 || (error.code==1 && [error.localizedDescription isEqual:
        @"Eject this device’s disks on this Mac before connecting it to the virtual Mac."]);
}

static BOOL USBHelperIsConfigured(void) {
    NSDictionary *info=NSBundle.mainBundle.infoDictionary;
    id helpers=info[@"SMPrivilegedExecutables"];
    id requirement=[helpers isKindOfClass:NSDictionary.class]?helpers[VIM_USB_SERVICE]:nil;
    id hash=info[@"VIMUSBHelperSourceHash"];
    return [requirement isKindOfClass:NSString.class] && [requirement length] &&
           [hash isKindOfClass:NSString.class] && [hash length];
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

static NSString *USBQEMUOptionValue(NSString *value) {
    return [value stringByReplacingOccurrencesOfString:@"," withString:@",,"];
}

static void USBConfigureLocalSocketBuffers(int fd) {
    if(fd<0)return;
    const int target=512*1024;
    int current=0;socklen_t len=sizeof(current);
    if(getsockopt(fd,SOL_SOCKET,SO_SNDBUF,&current,&len)<0||current<target)
        setsockopt(fd,SOL_SOCKET,SO_SNDBUF,&target,sizeof(target));
    current=0;len=sizeof(current);
    if(getsockopt(fd,SOL_SOCKET,SO_RCVBUF,&current,&len)<0||current<target)
        setsockopt(fd,SOL_SOCKET,SO_RCVBUF,&target,sizeof(target));
}

static NSDictionary *USBHelperIdentityPayload(NSDictionary *device,BOOL requireExactRegistryIfNoSerial) {
    NSMutableDictionary *payload=[NSMutableDictionary dictionaryWithDictionary:@{
        @"LocationID":device[@"LocationID"],
        @"VendorID":device[@"VendorID"],
        @"ProductID":device[@"ProductID"],
        @"TraceStorageMetadata":@([NSProcessInfo.processInfo.arguments containsObject:@"--trace-usb-storage"]),
    }];
    id rawSerial=device[@"SerialNumber"];
    NSString *serial=[rawSerial isKindOfClass:NSString.class]?[(NSString *)rawSerial stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet]:@"";
    if(serial.length) {
        payload[@"SerialNumber"]=serial;
    } else if(requireExactRegistryIfNoSerial) {
        NSNumber *entryID=[device[@"RegistryEntryID"] isKindOfClass:NSNumber.class]?device[@"RegistryEntryID"]:nil;
        if(entryID&&entryID.unsignedLongLongValue>0)payload[@"RegistryEntryID"]=entryID;
    }
    return payload;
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
- (instancetype)init {if((self=[super init])){_sessions=[NSMutableDictionary new];_preparedBootDevices=[NSMutableDictionary new];_retiringCharacters=[NSMutableDictionary new];_pendingIdentifiers=[NSMutableSet new];_unresolvedCleanups=[NSMutableDictionary new];_cleanupTimers=[NSMutableDictionary new];}return self;}
- (void)routingForDevice:(NSDictionary *)device bus:(NSString **)outBus ports:(NSArray<NSString *> **)outPorts bulkOnly:(BOOL *)outBulkOnly {
    // v1 storage compatibility keeps a device's existing BOT alternate
    // instead of entering the unreliable UAS path.
    unsigned int speed=[device[@"ConnectionSpeed"] unsignedIntValue];
    BOOL compatibility=[device[@"StorageInterface"] boolValue]&&speed>=kIOUSBHostConnectionSpeedSuper;
    // Preserve SuperSpeed where the guest has xHCI. On earlier guests,
    // usb-redir adapts the physical BOT packet boundary. Windows Vista/7
    // ship inbox EHCI+UHCI drivers (no inbox xHCI); useUSB2Only routes all
    // speeds to usb.0, whose ICH9 UHCI companions handle Low/Full-Speed
    // devices alongside EHCI. Windows 8+/10/11 expose only qemu-xhci (no
    // usb.0 bus); useXHCIOnly routes all speeds (incl. USB 2.0) to xhci.0.
    BOOL highSpeed=self.useUSB2Only||speed==kIOUSBHostConnectionSpeedHigh||(compatibility&&self.useUSB2Storage);
    NSString *bus=self.useXHCIOnly?@"xhci.0":(highSpeed?@"usb.0":@"xhci.0");
    if(outBus)*outBus=bus;
    if(outPorts)*outPorts=USBRootPorts(bus,self.useXHCIOnly,speed>=kIOUSBHostConnectionSpeedSuper);
    if(outBulkOnly)*outBulkOnly=compatibility;
}
- (void)openConnection {
    [self.connection invalidate];
    NSString *requirement=NSBundle.mainBundle.infoDictionary[@"SMPrivilegedExecutables"][VIM_USB_SERVICE];
    VIMPrivilegedConnection *connection=[[VIMPrivilegedConnection alloc] initWithMachServiceName:VIM_USB_SERVICE requirement:requirement];
    __weak VIMUSBClient *weakSelf=self;
    __weak VIMPrivilegedConnection *weakConnection=connection;
    connection.invalidationHandler=^{dispatch_async(dispatch_get_main_queue(),^{
        VIMUSBClient *client=weakSelf;
        if(client.connection==weakConnection)client.prepared=NO;
    });};
    self.connection=connection;[connection resume];
}
- (void)checkWithCompletion:(void (^)(BOOL valid))completion {
    if(!self.connection){completion(NO);return;}
    __block BOOL answered=NO;
    void (^finish)(BOOL)=^(BOOL valid){dispatch_async(dispatch_get_main_queue(),^{if(answered)return;answered=YES;completion(valid);});};
    id<VIMUSBHelperProtocol> proxy=[self.connection remoteObjectProxyWithErrorHandler:^(__unused NSError *error){finish(NO);}];
    [proxy statusWithReply:^(NSDictionary *status){finish([status[@"Protocol"] isEqual:@(VIM_USB_PROTOCOL)]&&
        [status[@"SourceHash"] isEqual:NSBundle.mainBundle.infoDictionary[@"VIMUSBHelperSourceHash"]]);}];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,5*NSEC_PER_SEC),dispatch_get_main_queue(),^{if(!answered){answered=YES;completion(NO);}});
}
+ (void)authorizeUsingTerminalWithCompletion:(void (^)(NSError *))completion {
    if(!USBHelperIsConfigured()){completion(VIMUSBError(VIMLocalized(@"usbclient.build-the-complete-app-with-its-usb-helper-before-authorizing", @"Build the complete app with its USB helper before authorizing it.")));return;}
    InstallUSBHelper(YES,completion);
}
- (void)prepareWithCompletion:(void (^)(NSError *))completion {
    if(self.stopped){completion(USBMachineStopped());return;}
    if(self.prepared){completion(nil);return;}
    if(self.preparing){completion(VIMUSBError(VIMLocalized(@"usbclient.usb-helper-setup-is-already-in-progress", @"USB helper setup is already in progress.")));return;}
    if(!USBHelperIsConfigured()){completion(VIMUSBError(VIMLocalized(@"usbclient.this-development-build-does-not-include-usb-capture-open-the", @"This development build does not include USB capture. Open the complete ChimeraVM app.")));return;}
    self.preparing=YES;[self openConnection];
    [self checkWithCompletion:^(BOOL valid){
        if(self.stopped){self.preparing=NO;completion(USBMachineStopped());return;}
        if(valid){self.preparing=NO;self.prepared=YES;completion(nil);return;}
        InstallUSBHelper(NO,^(NSError *failure){
            if(self.stopped){self.preparing=NO;completion(USBMachineStopped());return;}
            if(failure){self.preparing=NO;completion(failure);return;}
            [self openConnection];
            [self checkWithCompletion:^(BOOL ready){
                self.preparing=NO;
                if(self.stopped){completion(USBMachineStopped());return;}
                self.prepared=ready;
                completion(ready?nil:VIMUSBError(VIMLocalized(@"usbclient.the-usb-helper-did-not-become-available-try-connecting-the", @"The USB helper did not become available. Try connecting the device again.")));
            }];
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
    [control execute:@"device_add" arguments:request completion:^(__unused id value,NSError *error){
        if(![error.localizedDescription containsString:@"not found (in use?)"]){completion(error);return;}
        if(index+1<ports.count){
            [self tryUSBPorts:ports index:index+1 arguments:arguments control:control onAttempt:onAttempt completion:completion];
            return;
        }
        completion(VIMUSBError(VIMLocalized(@"discimage.this-virtual-mac-s-usb-ports-are-in-use-disconnect", @"This virtual machine’s USB ports are in use. Disconnect another image or USB device, then try again.")));
    }];
}
- (void)waitForAttachment:(NSString *)identifier control:(VIMQMPConnection *)control completion:(void (^)(NSError *))completion {
    [self waitForAttachment:identifier control:control preserveTransportError:NO completion:completion];
}
- (void)waitForAttachment:(NSString *)identifier control:(VIMQMPConnection *)control
   preserveTransportError:(BOOL)preserveTransportError completion:(void (^)(NSError *))completion {
    // usb-redir realizes detached. Its asynchronous protocol handshake can
    // reject the device after device_add has already returned success.
    NSDictionary *query=@{@"path":[@"/machine/peripheral/" stringByAppendingString:identifier],@"property":@"attached"};
    NSTimeInterval deadline=NSProcessInfo.processInfo.systemUptime+3.0;
    // When preserving QMP transport errors for boot prelaunch, never preempt an
    // in-flight qom-get before QMP's own 5-second response deadline produces a
    // code-3 transport timeout error.
    NSTimeInterval inFlightDeadline=deadline+5.5;
    dispatch_source_t timer=dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER,0,0,dispatch_get_main_queue());
    __block BOOL pending=NO;
    dispatch_source_set_timer(timer,DISPATCH_TIME_NOW,100*NSEC_PER_MSEC,0);
    dispatch_source_set_event_handler(timer,^{
        NSTimeInterval now=NSProcessInfo.processInfo.systemUptime;
        if(self.stopped) {
            dispatch_source_cancel(timer);
            completion(USBMachineStopped());
            return;
        }
        if(pending) {
            if(preserveTransportError) {
                if(now>=inFlightDeadline) {
                    dispatch_source_cancel(timer);
                    completion([NSError errorWithDomain:@"VirtualIntelMac.Control" code:3
                        userInfo:@{NSLocalizedDescriptionKey:VIMLocalized(@"qmpconnection.the-control-response-timed-out", @"The control response timed out.")}]);
                }
                return;
            }
            if(now>=deadline) {
                dispatch_source_cancel(timer);
                completion(USBAttachmentError());
            }
            return;
        }
        if(now>=deadline) {
            dispatch_source_cancel(timer);
            completion(USBAttachmentError());
            return;
        }
        pending=YES;
        [control execute:@"qom-get" arguments:query completion:^(id attached,NSError *error){
            pending=NO;
            if(dispatch_source_testcancel(timer))return;
            BOOL isBool=(attached==(__bridge id)kCFBooleanTrue||attached==(__bridge id)kCFBooleanFalse);
            BOOL expired=NSProcessInfo.processInfo.systemUptime>=deadline;
            if(!self.stopped&&!expired&&!error&&attached==(__bridge id)kCFBooleanFalse)return;
            dispatch_source_cancel(timer);
            if(self.stopped)completion(USBMachineStopped());
            else if(preserveTransportError&&USBErrorIsQMPTransportUncertain(error))completion(error);
            else if(!error&&attached==(__bridge id)kCFBooleanTrue)completion(nil);
            else if(!error&&!isBool&&preserveTransportError)completion([NSError errorWithDomain:@"VirtualIntelMac.Control" code:3 userInfo:@{NSLocalizedDescriptionKey:VIMLocalized(@"qmpconnection.invalid-control-response", @"Invalid control response.")}]);
            else completion(USBAttachmentError());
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
        id running=[status isKindOfClass:NSDictionary.class]?status[@"running"]:nil;
        if(running!=(__bridge id)kCFBooleanTrue && running!=(__bridge id)kCFBooleanFalse) {
            completion([NSError errorWithDomain:@"VirtualIntelMac.Control" code:3
                userInfo:@{NSLocalizedDescriptionKey:VIMLocalized(@"qmpconnection.invalid-control-response", @"Invalid control response.")}]);
            return;
        }
        if(![running boolValue] || (status[@"status"] && ![status[@"status"] isEqual:@"running"])) {
            completion(USBMachinePausedError());
            return;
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
            [control execute:@"chardev-remove" arguments:@{@"id":character} completion:^(__unused id ignored,NSError *rmError){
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
                [control execute:@"device_del" arguments:@{@"id":identifier} completion:^(__unused id ignored,NSError *delError){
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
        USBConfigureLocalSocketBuffers(fd);
        NSFileHandle *listener=[[NSFileHandle alloc] initWithFileDescriptor:fd closeOnDealloc:YES];
        __block BOOL completed=NO,chardevAdded=NO,deviceAdded=NO,deviceUncertain=NO;__block NSString *rootSession=nil;
        void (^finalizeFailure)(NSError *)=^(NSError *error){
            id<VIMUSBHelperProtocol> cleanup=[self.connection remoteObjectProxyWithErrorHandler:^(__unused NSError *ignored){}];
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
                [control execute:@"chardev-remove" arguments:@{@"id":character} completion:^(__unused id ignored,NSError *rmError){
                    if(!self.stopped&&rmError&&!USBErrorMeansNotFound(rmError))
                        [self scheduleCleanupReconciliationForIdentifier:identifier character:character control:control];
                    finalizeFailure(originalError);
                }];
            };
            if(deviceAdded) {
                // USB unplug is synchronous on QEMU's USB bus. Delete the device
                // before removing the chardev; retain deferred reconciliation if
                // either step times out or fails without confirming absence.
                [control execute:@"device_del" arguments:@{@"id":identifier} completion:^(__unused id ignored,NSError *delError){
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
                        [control execute:@"device_del" arguments:@{@"id":identifier} completion:^(__unused id ignored,NSError *delError){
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
        [proxy beginDevice:USBHelperIdentityPayload(device,NO)
            listener:listener processID:@(pid) reply:^(NSString *sessionID,NSError *failure){dispatch_async(dispatch_get_main_queue(),^{
            rootSession=sessionID;
            if(failure||self.stopped){finish(failure?:USBMachineStopped());return;}
            self.sessions[identifier]=@{@"RootID":sessionID,@"Character":character,@"Path":path};
            [control execute:@"chardev-add" arguments:@{@"id":character,@"backend":@{@"type":@"socket",@"data":@{
                @"addr":@{@"type":@"unix",@"data":@{@"path":path}},@"server":@NO}}} completion:^(__unused id result,NSError *error){
                if(error){
                    if(USBErrorIsQMPTransportUncertain(error))chardevAdded=YES;
                    [proxy statusWithReply:^(NSDictionary *status){dispatch_async(dispatch_get_main_queue(),^{
                        finish([status[@"LastConnectionError"] isKindOfClass:NSString.class]?VIMUSBError(status[@"LastConnectionError"]):error);
                    });}];return;
                }
                chardevAdded=YES;
                [proxy waitForCapture:sessionID reply:^(NSError *captureError){dispatch_async(dispatch_get_main_queue(),^{
                    if(captureError||self.stopped){finish(captureError?:USBMachineStopped());return;}
                    NSString *bus=nil;NSArray<NSString *> *ports=nil;BOOL compatibility=NO;
                    [self routingForDevice:device bus:&bus ports:&ports bulkOnly:&compatibility];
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
- (NSDictionary *)prepareBootDevice:(NSDictionary *)device directory:(NSString *)directory
                      occupiedPorts:(NSDictionary<NSString *,NSSet<NSString *> *> *)occupiedPorts
                              error:(NSError **)error {
    if(self.stopped){if(error)*error=USBMachineStopped();return nil;}
    NSString *identifier=device[@"Identifier"];
    if(![identifier isKindOfClass:NSString.class]||!identifier.length) {
        if(error)*error=VIMUSBError(VIMLocalized(@"usbclient.the-usb-device-identity-is-invalid", @"The USB device identity is invalid."));
        return nil;
    }
    if(self.sessions[identifier]||self.preparedBootDevices[identifier]||[self.pendingIdentifiers containsObject:identifier]) {
        if(error)*error=VIMUSBError(VIMLocalized(@"usbclient.this-usb-device-is-already-connected", @"This USB device is already connected."));
        return nil;
    }
    NSString *bus=nil;NSArray<NSString *> *ports=nil;BOOL compatibility=NO;
    [self routingForDevice:device bus:&bus ports:&ports bulkOnly:&compatibility];
    NSSet<NSString *> *occupied=occupiedPorts[bus];
    NSString *selectedPort=nil;
    for(NSString *candidate in ports)if(![occupied containsObject:candidate]){selectedPort=candidate;break;}
    if(!selectedPort) {
        if(error)*error=VIMUSBError(VIMLocalized(@"discimage.this-virtual-mac-s-usb-ports-are-in-use-disconnect", @"This virtual machine’s USB ports are in use. Disconnect another image or USB device, then try again."));
        return nil;
    }
    NSString *character=[NSString stringWithFormat:@"char-%@-%@",identifier,NSUUID.UUID.UUIDString];
    NSString *path=[directory stringByAppendingPathComponent:[NSString stringWithFormat:@"usb-%@",NSUUID.UUID.UUIDString]];
    struct sockaddr_un address={0};address.sun_family=AF_UNIX;
    if([path lengthOfBytesUsingEncoding:NSUTF8StringEncoding]>=sizeof(address.sun_path)) {
        if(error)*error=VIMUSBError(VIMLocalized(@"usbclient.the-usb-connection-path-is-too-long", @"The USB connection path is too long."));
        return nil;
    }
    strlcpy(address.sun_path,path.fileSystemRepresentation,sizeof(address.sun_path));
    int fd=socket(AF_UNIX,SOCK_STREAM,0);
    if(fd<0||bind(fd,(struct sockaddr *)&address,sizeof(address))||chmod(path.fileSystemRepresentation,0600)||listen(fd,1)) {
        if(fd>=0)close(fd);unlink(path.fileSystemRepresentation);
        if(error)*error=VIMUSBError(VIMLocalized(@"usbclient.the-local-usb-connection-could-not-be-created", @"The local USB connection could not be created."));
        return nil;
    }
    fcntl(fd,F_SETFD,FD_CLOEXEC);
    USBConfigureLocalSocketBuffers(fd);
    NSFileHandle *listener=[[NSFileHandle alloc] initWithFileDescriptor:fd closeOnDealloc:YES];
    NSArray<NSString *> *cliArgs=@[
        @"-chardev",[NSString stringWithFormat:@"socket,id=%@,path=%@,server=off",character,USBQEMUOptionValue(path)],
        @"-device",[NSString stringWithFormat:@"usb-redir,id=%@,chardev=%@,bus=%@,port=%@,bulk-only=%@",
            identifier,character,bus,selectedPort,compatibility?@"true":@"false"],
    ];
    NSDictionary *prepared=@{
        @"Device":device,
        @"Identifier":identifier,
        @"Character":character,
        @"Path":path,
        @"Directory":directory,
        @"Bus":bus,
        @"Port":selectedPort,
        @"BulkOnly":@(compatibility),
        @"Listener":listener,
        @"Arguments":cliArgs,
    };
    [self.pendingIdentifiers addObject:identifier];
    self.preparedBootDevices[identifier]=prepared;
    return prepared;
}
- (void)abortBootDevice:(NSDictionary *)prepared control:(VIMQMPConnection *)control completion:(void (^)(void))completion {
    if(![prepared isKindOfClass:NSDictionary.class]){if(completion)completion();return;}
    NSString *identifier=prepared[@"Identifier"];
    NSString *character=prepared[@"Character"];
    NSString *path=prepared[@"Path"];
    NSFileHandle *listener=prepared[@"Listener"];
    [listener closeAndReturnError:NULL];
    if(path.length)unlink(path.fileSystemRepresentation);
    if(identifier.length)[self.preparedBootDevices removeObjectForKey:identifier];
    void (^done)(void)=^{
        if(identifier.length) {
            [self.sessions removeObjectForKey:identifier];
            [self.pendingIdentifiers removeObject:identifier];
        }
        if(completion)completion();
    };
    if(self.stopped||!control||!identifier.length||!character.length){done();return;}
    [control execute:@"device_del" arguments:@{@"id":identifier} completion:^(__unused id ignored,NSError *delError){
        if(!self.stopped&&delError&&!USBErrorMeansNotFound(delError)) {
            [self scheduleCleanupReconciliationForIdentifier:identifier character:character control:control];
            done();
            return;
        }
        [control execute:@"chardev-remove" arguments:@{@"id":character} completion:^(__unused id ignored2,NSError *rmError){
            if(!self.stopped&&rmError&&!USBErrorMeansNotFound(rmError))
                [self scheduleCleanupReconciliationForIdentifier:identifier character:character control:control];
            done();
        }];
    }];
}
- (void)completeBootDevice:(NSDictionary *)prepared device:(NSDictionary *)currentDevice processID:(pid_t)pid control:(VIMQMPConnection *)control completion:(void (^)(NSError *))completion {
    [self completeBootDevice:prepared device:currentDevice processID:pid control:control releaseMountedStorage:nil completion:completion];
}
- (void)completeBootDevice:(NSDictionary *)prepared device:(NSDictionary *)currentDevice processID:(pid_t)pid
                   control:(VIMQMPConnection *)control
     releaseMountedStorage:(void (^)(void (^done)(NSError *error)))releaseMountedStorage
                completion:(void (^)(NSError *))completion {
    [self completeBootDevice:prepared device:currentDevice processID:pid control:control
       releaseMountedStorage:releaseMountedStorage shouldAbort:nil completion:completion];
}
- (void)completeBootDevice:(NSDictionary *)prepared device:(NSDictionary *)currentDevice processID:(pid_t)pid
                   control:(VIMQMPConnection *)control
     releaseMountedStorage:(void (^)(void (^done)(NSError *error)))releaseMountedStorage
               shouldAbort:(BOOL (^)(void))shouldAbort
                completion:(void (^)(NSError *))completion {
    NSDictionary *device=[currentDevice isKindOfClass:NSDictionary.class]?currentDevice:prepared[@"Device"];
    NSString *identifier=prepared[@"Identifier"];
    NSString *directory=prepared[@"Directory"]?:[prepared[@"Path"] stringByDeletingLastPathComponent];
    NSString *bus=prepared[@"Bus"];
    NSString *port=prepared[@"Port"];
    BOOL bulkOnly=[prepared[@"BulkOnly"] boolValue];
    __block NSString *activeCharacter=prepared[@"Character"];
    __block NSString *activePath=prepared[@"Path"];
    __block NSFileHandle *activeListener=prepared[@"Listener"];
    __block BOOL completed=NO;
    __block NSString *rootSession=nil;
    void (^finalizeFailure)(NSError *)=^(NSError *error){
        id<VIMUSBHelperProtocol> cleanup=[self.connection remoteObjectProxyWithErrorHandler:^(__unused NSError *ignored){}];
        if(rootSession)[cleanup endSession:rootSession reply:^{}];
        [self.sessions removeObjectForKey:identifier];
        [self.preparedBootDevices removeObjectForKey:identifier];
        [self.pendingIdentifiers removeObject:identifier];
        completion(error);
    };
    void (^finish)(NSError *)=^(NSError *error){
        if(completed)return;completed=YES;
        [activeListener closeAndReturnError:NULL];
        if(activePath.length)unlink(activePath.fileSystemRepresentation);
        [self.preparedBootDevices removeObjectForKey:identifier];
        if(!error) {
            NSDictionary *existing=self.sessions[identifier];
            if([existing isKindOfClass:NSDictionary.class]) {
                NSMutableDictionary *confirmed=[existing mutableCopy];
                confirmed[@"AttachmentConfirmed"]=@YES;
                self.sessions[identifier]=[confirmed copy];
            }
            [self.pendingIdentifiers removeObject:identifier];
            completion(nil);
            return;
        }
        if(USBErrorIsQMPTransportUncertain(error)&&rootSession&&self.sessions[identifier]) {
            // Helper already captured the device, but QMP transport failed
            // while verifying attachment. Keep the live session intact without
            // tearing down QEMU so the startup coordinator can reconnect QMP
            // and reconcile actual attachment state.
            [self.pendingIdentifiers removeObject:identifier];
            completion(error);
            return;
        }
        if(self.stopped||!control) {
            finalizeFailure(error);
            return;
        }
        NSString *characterToRemove=activeCharacter;
        // Remove the CLI-created usb-redir device and its chardev before
        // resuming the guest so a failed boot attachment leaves no orphan port.
        [control execute:@"device_del" arguments:@{@"id":identifier} completion:^(__unused id ignored,NSError *delError){
            if(!self.stopped&&delError&&!USBErrorMeansNotFound(delError)) {
                [self scheduleCleanupReconciliationForIdentifier:identifier character:characterToRemove control:control];
                finalizeFailure(error);
                return;
            }
            [control execute:@"chardev-remove" arguments:@{@"id":characterToRemove} completion:^(__unused id ignored2,NSError *rmError){
                if(!self.stopped&&rmError&&!USBErrorMeansNotFound(rmError))
                    [self scheduleCleanupReconciliationForIdentifier:identifier character:characterToRemove control:control];
                finalizeFailure(error);
            }];
        }];
    };
    if(!self.prepared||self.stopped||(shouldAbort&&shouldAbort())){finish((self.stopped||(shouldAbort&&shouldAbort()))?USBMachineStopped():VIMUSBError(VIMLocalized(@"usbclient.usb-capture-is-not-ready", @"USB capture is not ready.")));return;}
    if(!device||!identifier.length||!activeCharacter.length||!activeListener||!control){finish(VIMUSBError(VIMLocalized(@"usbclient.the-usb-request-is-invalid", @"The USB request is invalid.")));return;}
    [self attemptBeginBootDevice:device identifier:identifier directory:directory bus:bus port:port bulkOnly:bulkOnly
                       character:activeCharacter path:activePath listener:activeListener
                       processID:pid control:control releaseMountedStorage:releaseMountedStorage
                     shouldAbort:shouldAbort attempt:0
                     isCompleted:^BOOL{return completed;}
                   updateBinding:^(NSString *newCharacter,NSString *newPath,NSFileHandle *newListener){
                       activeCharacter=newCharacter;activePath=newPath;activeListener=newListener;
                   }
                  setRootSession:^(NSString *sessionID){rootSession=sessionID;}
                          finish:finish];
}
- (void)attemptBeginBootDevice:(NSDictionary *)device identifier:(NSString *)identifier directory:(NSString *)directory
                           bus:(NSString *)bus port:(NSString *)port bulkOnly:(BOOL)bulkOnly
                     character:(NSString *)character path:(NSString *)path listener:(NSFileHandle *)listener
                     processID:(pid_t)pid control:(VIMQMPConnection *)control
         releaseMountedStorage:(void (^)(void (^done)(NSError *error)))releaseMountedStorage
                   shouldAbort:(BOOL (^)(void))shouldAbort
                       attempt:(NSUInteger)attempt
                   isCompleted:(BOOL (^)(void))isCompleted
                 updateBinding:(void (^)(NSString *character,NSString *path,NSFileHandle *listener))updateBinding
                setRootSession:(void (^)(NSString *sessionID))setRootSession
                        finish:(void (^)(NSError *))finish {
    BOOL (^isCancelled)(void)=^BOOL{return self.stopped||isCompleted()||(shouldAbort&&shouldAbort());};
    if(isCancelled()){finish(USBMachineStopped());return;}
    __weak VIMUSBClient *weakSelf=self;
    id<VIMUSBHelperProtocol> proxy=[self.connection remoteObjectProxyWithErrorHandler:^(NSError *error){
        dispatch_async(dispatch_get_main_queue(),^{finish(error);});
    }];
    [proxy beginDevice:USBHelperIdentityPayload(device,YES)
        listener:listener processID:@(pid) reply:^(NSString *sessionID,NSError *failure){dispatch_async(dispatch_get_main_queue(),^{
        VIMUSBClient *client=weakSelf;
        if(!client||isCancelled()) {
            if(sessionID){id<VIMUSBHelperProtocol> cleanup=[client.connection remoteObjectProxyWithErrorHandler:^(__unused NSError *ignored){}];[cleanup endSession:sessionID reply:^{}];}
            finish(USBMachineStopped());
            return;
        }
        BOOL mountedRemount=(failure&&!sessionID&&releaseMountedStorage&&attempt<2&&
            USBErrorMeansMountedStorage(failure));
        if(mountedRemount) {
            // Previous worker teardown can reattach the host driver and
            // remount a storage volume right before fresh resolution.
            // Release non-protected volumes once the old worker has exited
            // and retry beginDevice on the still-open listener socket.
            releaseMountedStorage(^(NSError *releaseError){dispatch_async(dispatch_get_main_queue(),^{
                VIMUSBClient *cur=weakSelf;
                if(!cur||isCancelled()){finish(USBMachineStopped());return;}
                if(releaseError){finish(releaseError);return;}
                [cur attemptBeginBootDevice:device identifier:identifier directory:directory bus:bus port:port bulkOnly:bulkOnly
                                  character:character path:path listener:listener processID:pid control:control
                      releaseMountedStorage:releaseMountedStorage shouldAbort:shouldAbort attempt:attempt+1
                                isCompleted:isCompleted updateBinding:updateBinding setRootSession:setRootSession finish:finish];
            });});
            return;
        }
        setRootSession(sessionID);
        if(failure||client.stopped){finish(failure?:USBMachineStopped());return;}
        client.sessions[identifier]=@{@"RootID":sessionID,@"Character":character,@"Path":path,@"AttachmentConfirmed":@NO};
        [proxy waitForCapture:sessionID reply:^(NSError *captureError){dispatch_async(dispatch_get_main_queue(),^{
            VIMUSBClient *cur=weakSelf;
            if(!cur||isCancelled()){finish(USBMachineStopped());return;}
            BOOL workerMountedRemount=(captureError&&releaseMountedStorage&&attempt<2&&
                directory.length&&bus.length&&port.length&&
                USBErrorMeansMountedStorage(captureError));
            if(workerMountedRemount) {
                // If macOS remounted storage between beginDevice and worker
                // capture (after accept consumed the first listener), tear down
                // the paused QEMU endpoint, release authorized storage, and
                // re-bind a fresh socket+chardev+device before retrying.
                id<VIMUSBHelperProtocol> cleanup=[cur.connection remoteObjectProxyWithErrorHandler:^(__unused NSError *ignored){}];
                [cleanup endSession:sessionID reply:^{}];
                setRootSession(nil);
                [cur.sessions removeObjectForKey:identifier];
                [listener closeAndReturnError:NULL];
                if(path.length)unlink(path.fileSystemRepresentation);
                [control execute:@"device_del" arguments:@{@"id":identifier} completion:^(__unused id ignored,NSError *delError){
                    VIMUSBClient *c1=weakSelf;
                    if(!c1||isCancelled()){finish(USBMachineStopped());return;}
                    if(delError&&!USBErrorMeansNotFound(delError)){finish(captureError);return;}
                    [control execute:@"chardev-remove" arguments:@{@"id":character} completion:^(__unused id ignored2,NSError *rmError){
                        VIMUSBClient *c2=weakSelf;
                        if(!c2||isCancelled()){finish(USBMachineStopped());return;}
                        if(rmError&&!USBErrorMeansNotFound(rmError)){finish(captureError);return;}
                        releaseMountedStorage(^(NSError *releaseError){dispatch_async(dispatch_get_main_queue(),^{
                            VIMUSBClient *c3=weakSelf;
                            if(!c3||isCancelled()){finish(USBMachineStopped());return;}
                            if(releaseError){finish(releaseError);return;}
                            NSString *newCharacter=[NSString stringWithFormat:@"char-%@-%@",identifier,NSUUID.UUID.UUIDString];
                            NSString *newPath=[directory stringByAppendingPathComponent:[NSString stringWithFormat:@"usb-%@",NSUUID.UUID.UUIDString]];
                            struct sockaddr_un addr={0};addr.sun_family=AF_UNIX;
                            if([newPath lengthOfBytesUsingEncoding:NSUTF8StringEncoding]>=sizeof(addr.sun_path)){finish(captureError);return;}
                            strlcpy(addr.sun_path,newPath.fileSystemRepresentation,sizeof(addr.sun_path));
                            int fd=socket(AF_UNIX,SOCK_STREAM,0);
                            if(fd<0||bind(fd,(struct sockaddr *)&addr,sizeof(addr))||chmod(newPath.fileSystemRepresentation,0600)||listen(fd,1)) {
                                if(fd>=0)close(fd);unlink(newPath.fileSystemRepresentation);finish(captureError);return;
                            }
                            fcntl(fd,F_SETFD,FD_CLOEXEC);
                            USBConfigureLocalSocketBuffers(fd);
                            NSFileHandle *newListener=[[NSFileHandle alloc] initWithFileDescriptor:fd closeOnDealloc:YES];
                            updateBinding(newCharacter,newPath,newListener);
                            [control execute:@"chardev-add" arguments:@{@"id":newCharacter,@"backend":@{@"type":@"socket",@"data":@{
                                @"addr":@{@"type":@"unix",@"data":@{@"path":newPath}},@"server":@NO}}} completion:^(__unused id r1,NSError *e1){
                                VIMUSBClient *c4=weakSelf;
                                if(!c4||isCancelled()){finish(USBMachineStopped());return;}
                                if(e1){finish(e1);return;}
                                [control execute:@"device_add" arguments:@{@"driver":@"usb-redir",@"id":identifier,@"bus":bus,@"port":port,@"chardev":newCharacter,@"bulk-only":@(bulkOnly)} completion:^(__unused id r2,NSError *e2){
                                    VIMUSBClient *c5=weakSelf;
                                    if(!c5||isCancelled()){finish(USBMachineStopped());return;}
                                    if(e2){finish(e2);return;}
                                    [c5 attemptBeginBootDevice:device identifier:identifier directory:directory bus:bus port:port bulkOnly:bulkOnly
                                                     character:newCharacter path:newPath listener:newListener processID:pid control:control
                                         releaseMountedStorage:releaseMountedStorage shouldAbort:shouldAbort attempt:attempt+1
                                                   isCompleted:isCompleted updateBinding:updateBinding setRootSession:setRootSession finish:finish];
                                }];
                            }];
                        });});
                    }];
                }];
                return;
            }
            if(captureError){finish(captureError);return;}
            // Wait for QEMU to finish attaching the usb-redir device while
            // still paused in RUN_STATE_PRELAUNCH (-S), so guest firmware
            // always sees the device on instruction 0 after QMP cont.
            [cur waitForAttachment:identifier control:control preserveTransportError:YES completion:finish];
        });}];
    });}];
}
- (void)reconcileBootDevices:(NSArray<NSString *> *)identifiers control:(VIMQMPConnection *)control
                  completion:(void (^)(NSSet<NSString *> *droppedIdentifiers))completion {
    [self reconcileBootDevices:identifiers control:control resultCompletion:^(NSSet<NSString *> *dropped,BOOL transportUncertain){
        (void)transportUncertain;
        if(completion)completion(dropped);
    }];
}
- (void)reconcileBootDevices:(NSArray<NSString *> *)identifiers control:(VIMQMPConnection *)control
            resultCompletion:(void (^)(NSSet<NSString *> *droppedIdentifiers,BOOL transportUncertain))completion {
    if(self.stopped||!control||!identifiers.count){if(completion)completion([NSSet set],NO);return;}
    [self reconcileBootDevices:[identifiers copy] index:0 dropped:[NSMutableSet set] control:control resultCompletion:completion];
}
- (void)reconcileBootDevices:(NSArray<NSString *> *)identifiers index:(NSUInteger)index
                     dropped:(NSMutableSet<NSString *> *)dropped control:(VIMQMPConnection *)control
            resultCompletion:(void (^)(NSSet<NSString *> *droppedIdentifiers,BOOL transportUncertain))completion {
    if(self.stopped||index>=identifiers.count) {
        if(completion)completion([dropped copy],NO);
        return;
    }
    NSString *identifier=identifiers[index];
    NSDictionary *session=self.sessions[identifier];
    if(!session) {
        [dropped addObject:identifier];
        [self reconcileBootDevices:identifiers index:index+1 dropped:dropped control:control resultCompletion:completion];
        return;
    }
    __weak VIMUSBClient *weakSelf=self;
    NSString *path=[@"/machine/peripheral/" stringByAppendingString:identifier];
    [control execute:@"qom-get" arguments:@{@"path":path,@"property":@"attached"} completion:^(id result,NSError *error){
        VIMUSBClient *cur=weakSelf;
        if(!cur||cur.stopped){if(completion)completion([dropped copy],NO);return;}
        if(!error&&result==(__bridge id)kCFBooleanTrue) {
            if(![session[@"AttachmentConfirmed"] boolValue]) {
                NSMutableDictionary *confirmed=[session mutableCopy];
                confirmed[@"AttachmentConfirmed"]=@YES;
                cur.sessions[identifier]=[confirmed copy];
            }
            [cur reconcileBootDevices:identifiers index:index+1 dropped:dropped control:control resultCompletion:completion];
            return;
        }
        // If QMP transport itself died, is not ready, or returned a malformed
        // non-boolean attachment value, stop immediately and signal
        // uncertainty to the startup coordinator rather than fabricating
        // unplug events or tearing down captured helper sessions.
        BOOL resultIsBool=(result==(__bridge id)kCFBooleanTrue||result==(__bridge id)kCFBooleanFalse);
        if(USBErrorIsQMPTransportUncertain(error)||(!error&&!resultIsBool)) {
            if(completion)completion([dropped copy],YES);
            return;
        }
        // If QMP was interrupted before initial attachment confirmation, the
        // helper's asynchronous usb_redir_hello handshake may still be in
        // flight after reconnect. Wait the normal attachment window before
        // declaring the device disconnected.
        if(!error&&![session[@"AttachmentConfirmed"] boolValue]) {
            [cur waitForAttachment:identifier control:control preserveTransportError:YES completion:^(NSError *waitError){
                VIMUSBClient *afterWait=weakSelf;
                if(!afterWait||afterWait.stopped){if(completion)completion([dropped copy],NO);return;}
                if(!waitError) {
                    NSDictionary *liveSession=afterWait.sessions[identifier];
                    if([liveSession isKindOfClass:NSDictionary.class]) {
                        NSMutableDictionary *confirmed=[liveSession mutableCopy];
                        confirmed[@"AttachmentConfirmed"]=@YES;
                        afterWait.sessions[identifier]=[confirmed copy];
                    }
                    [afterWait reconcileBootDevices:identifiers index:index+1 dropped:dropped control:control resultCompletion:completion];
                    return;
                }
                if(USBErrorIsQMPTransportUncertain(waitError)) {
                    if(completion)completion([dropped copy],YES);
                    return;
                }
                [afterWait dropUnattachedBootDevice:identifier session:session identifiers:identifiers index:index dropped:dropped control:control notFound:NO resultCompletion:completion];
            }];
            return;
        }
        [cur dropUnattachedBootDevice:identifier session:session identifiers:identifiers index:index dropped:dropped control:control notFound:USBErrorMeansNotFound(error) resultCompletion:completion];
    }];
}
- (void)dropUnattachedBootDevice:(NSString *)identifier session:(NSDictionary *)session
                     identifiers:(NSArray<NSString *> *)identifiers index:(NSUInteger)index
                         dropped:(NSMutableSet<NSString *> *)dropped control:(VIMQMPConnection *)control
                        notFound:(BOOL)notFound
                resultCompletion:(void (^)(NSSet<NSString *> *droppedIdentifiers,BOOL transportUncertain))completion {
    // Device disconnected while another boot device was preparing, or
    // was already removed from QEMU. Tear down QEMU objects and helper.
    __weak VIMUSBClient *weakSelf=self;
    [dropped addObject:identifier];
    NSString *character=session[@"Character"];
    NSString *rootID=session[@"RootID"];
    NSString *sockPath=session[@"Path"];
    id<VIMUSBHelperProtocol> cleanup=[self.connection remoteObjectProxyWithErrorHandler:^(__unused NSError *ignored){}];
    if(rootID.length)[cleanup endSession:rootID reply:^{}];
    [self.sessions removeObjectForKey:identifier];
    if(sockPath.length)unlink(sockPath.fileSystemRepresentation);
    if(notFound) {
        if(character.length) {
            [control execute:@"chardev-remove" arguments:@{@"id":character} completion:^(__unused id ignored2,NSError *rmError){
                VIMUSBClient *nextCur=weakSelf;
                if(!nextCur||nextCur.stopped){if(completion)completion([dropped copy],NO);return;}
                if(rmError&&!USBErrorMeansNotFound(rmError))
                    [nextCur scheduleCleanupReconciliationForIdentifier:identifier character:character control:control];
                if(USBErrorIsQMPTransportUncertain(rmError)) {
                    if(completion)completion([dropped copy],YES);
                    return;
                }
                [nextCur reconcileBootDevices:identifiers index:index+1 dropped:dropped control:control resultCompletion:completion];
            }];
        } else {
            [self reconcileBootDevices:identifiers index:index+1 dropped:dropped control:control resultCompletion:completion];
        }
        return;
    }
    [control execute:@"device_del" arguments:@{@"id":identifier} completion:^(__unused id ignored,NSError *delError){
        VIMUSBClient *nextCur=weakSelf;
        if(!nextCur||nextCur.stopped){if(completion)completion([dropped copy],NO);return;}
        if(delError&&!USBErrorMeansNotFound(delError)) {
            if(character.length)[nextCur scheduleCleanupReconciliationForIdentifier:identifier character:character control:control];
            if(USBErrorIsQMPTransportUncertain(delError)) {
                if(completion)completion([dropped copy],YES);
                return;
            }
            [nextCur reconcileBootDevices:identifiers index:index+1 dropped:dropped control:control resultCompletion:completion];
            return;
        }
        if(!character.length){[nextCur reconcileBootDevices:identifiers index:index+1 dropped:dropped control:control resultCompletion:completion];return;}
        [control execute:@"chardev-remove" arguments:@{@"id":character} completion:^(__unused id ignored2,NSError *rmError){
            VIMUSBClient *afterCur=weakSelf;
            if(!afterCur||afterCur.stopped){if(completion)completion([dropped copy],NO);return;}
            if(rmError&&!USBErrorMeansNotFound(rmError))
                [afterCur scheduleCleanupReconciliationForIdentifier:identifier character:character control:control];
            if(USBErrorIsQMPTransportUncertain(rmError)) {
                if(completion)completion([dropped copy],YES);
                return;
            }
            [afterCur reconcileBootDevices:identifiers index:index+1 dropped:dropped control:control resultCompletion:completion];
        }];
    }];
}
- (void)disconnectDevice:(NSString *)identifier control:(VIMQMPConnection *)control completion:(void (^)(NSError *))completion {
    NSDictionary *session=self.sessions[identifier];
    if(!session){completion(VIMUSBError(VIMLocalized(@"usbclient.this-usb-connection-has-already-ended", @"This USB connection has already ended.")));return;}
    NSString *character=session[@"Character"];
    NSString *rootID=session[@"RootID"];
    NSString *path=session[@"Path"];
    self.retiringCharacters[identifier]=character;
    [control execute:@"device_del" arguments:@{@"id":identifier} completion:^(id result,NSError *error){
        (void)result;
        BOOL notFound=USBErrorMeansNotFound(error);
        if(error&&!notFound){[self.retiringCharacters removeObjectForKey:identifier];completion(error);return;}
        id<VIMUSBHelperProtocol> proxy=[self.connection remoteObjectProxyWithErrorHandler:^(__unused NSError *failure){}];
        if(rootID.length)[proxy endSession:rootID reply:^{}];
        [self.sessions removeObjectForKey:identifier];
        if(path.length)unlink(path.fileSystemRepresentation);
        if(notFound) {
            // QEMU already removed the device, so DEVICE_DELETED will not arrive;
            // clean up any lingering chardev directly and complete without error
            // so callers clear their attached-device menu state.
            [self.retiringCharacters removeObjectForKey:identifier];
            if(character.length&&!self.stopped) {
                [control execute:@"chardev-remove" arguments:@{@"id":character} completion:^(id ignored,NSError *rmError){
                    (void)ignored;
                    if(!self.stopped&&rmError&&!USBErrorMeansNotFound(rmError))
                        [self scheduleCleanupReconciliationForIdentifier:identifier character:character control:control];
                    completion(nil);
                }];
                return;
            }
        }
        completion(nil);
    }];
}
- (void)deviceWasDeleted:(NSString *)identifier control:(VIMQMPConnection *)control {
    if(!identifier.length)return; // DEVICE_DELETED can describe an anonymous device.
    NSString *character=self.retiringCharacters[identifier];if(!character)return;
    [self.retiringCharacters removeObjectForKey:identifier];
    [control execute:@"chardev-remove" arguments:@{@"id":character} completion:^(__unused id ignored,NSError *error){
        if(!self.stopped&&error&&!USBErrorMeansNotFound(error))
            [self scheduleCleanupReconciliationForIdentifier:identifier character:character control:control];
    }];
}
- (void)stop {
    self.stopped=YES;self.prepared=NO;
    [self.connection invalidate];self.connection=nil;
    for(dispatch_source_t timer in self.cleanupTimers.allValues)dispatch_source_cancel(timer);
    [self.cleanupTimers removeAllObjects];
    [self.unresolvedCleanups removeAllObjects];
    for(NSDictionary *prepared in self.preparedBootDevices.allValues) {
        [prepared[@"Listener"] closeAndReturnError:NULL];
        NSString *preparedPath=prepared[@"Path"];
        if(preparedPath.length)unlink(preparedPath.fileSystemRepresentation);
    }
    [self.preparedBootDevices removeAllObjects];
    for(NSDictionary *session in self.sessions.allValues)unlink([session[@"Path"] fileSystemRepresentation]);
    [self.sessions removeAllObjects];
    [self.retiringCharacters removeAllObjects];
    [self.pendingIdentifiers removeAllObjects];
}
- (void)dealloc {[_connection invalidate];}
@end
