#import <Foundation/Foundation.h>
@import IOKit;
@import IOKit.usb;
#import "../USBHelper/VIMUSBDevicePolicy.h"
#import <IOKit/usb/IOUSBHostFamilyDefinitions.h>

/// Release only whole disks below this exact external USB registry device.
/// Force is caller-confirmed and can discard outstanding host writes.
void VIMHostReleaseUSBDisks(NSDictionary *device,NSArray<NSURL *> *protectedURLs,BOOL force,void (^completion)(NSError *));
/// Current selected-device disks/mounts, re-resolved before every operation.
/// Protected volumes may not be unmounted, even with Force Unmount.
NSDictionary *VIMHostUSBStorageInfo(NSDictionary *device,NSArray<NSURL *> *protectedURLs,NSError **error);
/// Request scoped IOKit storage-interface consent in the authenticated user's
/// session. No raw disk/file access; works before a drive publishes IOMedia.
/// Completes on the main queue. Must precede unmount/capture, not menu hover.
void VIMHostRequestUSBStorageAccess(NSDictionary *device,NSArray<NSURL *> *protectedURLs,void (^completion)(NSError *));
/// Same as VIMHostRequestUSBStorageAccess, but distinguishes an explicit IOKit
/// policy check (verifiedStorageAccess=YES) from a snapshot where no storage
/// interface or disk was visible yet (verifiedStorageAccess=NO, error=nil).
void VIMHostRequestUSBStorageAccessWithResult(NSDictionary *device,NSArray<NSURL *> *protectedURLs,void (^completion)(BOOL verifiedStorageAccess,NSError *error));
/// Registry hot-plug notifications only; no polling, device open or capture.
void VIMStartHostUSBNotifications(void);

static inline NSString *VIMUSBTrimmedStringProperty(id value) {
    if(![value isKindOfClass:NSString.class])return @"";
    return [(NSString *)value stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
}

static inline BOOL VIMHostUSBDeviceMatchesPreserved(NSDictionary *candidate,NSDictionary *preserved) {
    if(![candidate isKindOfClass:NSDictionary.class]||![preserved isKindOfClass:NSDictionary.class])return NO;
    if(![candidate[@"LocationID"] isEqual:preserved[@"LocationID"]]||
       ![candidate[@"VendorID"] isEqual:preserved[@"VendorID"]]||
       ![candidate[@"ProductID"] isEqual:preserved[@"ProductID"]])return NO;
    NSNumber *origRelease=preserved[@"DeviceRelease"],*candRelease=candidate[@"DeviceRelease"];
    if([origRelease isKindOfClass:NSNumber.class]&&[candRelease isKindOfClass:NSNumber.class]&&
       ![origRelease isEqual:candRelease])return NO;
    NSString *origSerial=VIMUSBTrimmedStringProperty(preserved[@"SerialNumber"]);
    NSString *candSerial=VIMUSBTrimmedStringProperty(candidate[@"SerialNumber"]);
    if(origSerial.length)return candSerial.length&&[candSerial isEqual:origSerial];
    if(candSerial.length)return NO;
    // Devices without a USB serial number cannot distinguish an identical-model
    // swap on the same port once IOKit creates a new registry node. Require the
    // exact same IORegistryEntryID to confirm the physical device never left.
    NSNumber *origEntry=preserved[@"RegistryEntryID"],*candEntry=candidate[@"RegistryEntryID"];
    return [origEntry isKindOfClass:NSNumber.class]&&[candEntry isKindOfClass:NSNumber.class]&&
           origEntry.unsignedLongLongValue>0&&[origEntry isEqual:candEntry];
}

/// Preserve known storage/speed metadata when a fresh registry snapshot during
/// post-teardown re-enumeration has not published mass-storage interfaces yet.
static inline NSDictionary *VIMMergePreservedUSBDeviceMetadata(NSDictionary *matched,NSDictionary *preserved) {
    if(![matched isKindOfClass:NSDictionary.class])return preserved;
    if(![preserved isKindOfClass:NSDictionary.class])return matched;
    NSMutableDictionary *merged=[matched mutableCopy];
    if([preserved[@"StorageInterface"] boolValue]&&![merged[@"StorageInterface"] boolValue])
        merged[@"StorageInterface"]=@YES;
    if([merged[@"ConnectionSpeed"] unsignedIntValue]==0&&[preserved[@"ConnectionSpeed"] unsignedIntValue]>0)
        merged[@"ConnectionSpeed"]=preserved[@"ConnectionSpeed"];
    if(![VIMUSBTrimmedStringProperty(merged[@"SerialNumber"]) length]&&[VIMUSBTrimmedStringProperty(preserved[@"SerialNumber"]) length])
        merged[@"SerialNumber"]=VIMUSBTrimmedStringProperty(preserved[@"SerialNumber"]);
    if(!merged[@"DeviceRelease"]&&preserved[@"DeviceRelease"])
        merged[@"DeviceRelease"]=preserved[@"DeviceRelease"];
    if(!merged[@"RegistryEntryID"]&&preserved[@"RegistryEntryID"])
        merged[@"RegistryEntryID"]=preserved[@"RegistryEntryID"];
    return [merged copy];
}

typedef NS_ENUM(NSInteger,VIMStartupProbeDisposition) {
    VIMStartupProbeDispositionRunning=0,
    VIMStartupProbeDispositionConfirmedPrelaunch=1,
    VIMStartupProbeDispositionUncertain=2,
};

/// Classify a QMP query-status reply during prelaunch startup recovery.
/// Only explicit running=true counts as running, and only explicit
/// running=false + status="prelaunch" permits reissuing cont or aborting an
/// incomplete launch. All other states (e.g. io-error, paused, malformed) are
/// treated as uncertain so recovery never replays cont or kills a live guest.
static inline VIMStartupProbeDisposition VIMClassifyStartupQueryStatus(id statusResult) {
    if(![statusResult isKindOfClass:NSDictionary.class])return VIMStartupProbeDispositionUncertain;
    id runningVal=statusResult[@"running"];
    if(![runningVal isKindOfClass:NSNumber.class]||CFGetTypeID((__bridge CFTypeRef)runningVal)!=CFBooleanGetTypeID())
        return VIMStartupProbeDispositionUncertain;
    if([runningVal boolValue])return VIMStartupProbeDispositionRunning;
    NSString *runState=[statusResult[@"status"] isKindOfClass:NSString.class]?statusResult[@"status"]:nil;
    if([runState isEqual:@"prelaunch"])return VIMStartupProbeDispositionConfirmedPrelaunch;
    return VIMStartupProbeDispositionUncertain;
}

/// Only a definitive QMP command error (code 1/2, not transport/protocol
/// uncertainty code 3) preserves a prior confirmed-prelaunch assumption after
/// transmitting cont.
static inline BOOL VIMStartupContErrorKeepsConfirmedPrelaunch(NSError *error) {
    if(!error)return NO;
    return [error.domain isEqual:@"VirtualIntelMac.Control"]&&error.code!=3;
}

/// Append QEMU's -S (start paused in prelaunch) flag using explicit state
/// tracking rather than scanning argv strings, so a VM named "-S" never fools
/// startup coordination into skipping -S.
static inline void VIMEnsureStartPausedFlag(NSMutableArray<NSString *> *arguments,BOOL *hasStartPausedFlag) {
    if(!arguments||!hasStartPausedFlag||*hasStartPausedFlag)return;
    [arguments addObject:@"-S"];
    *hasStartPausedFlag=YES;
}

/// Whether cancelling a prelaunch startup must preserve the user's explicit
/// reset / restart-to-boot-menu intent and preserved USB attachments so the
/// termination handler still performs the requested relaunch.
static inline BOOL VIMShouldPreserveResetOnPrelaunchAbort(BOOL forceResetRequested,BOOL shutdownRequested) {
    return forceResetRequested&&!shutdownRequested;
}

/// Handle an initial set_link failure while still in prelaunch (-S).
/// Never clears pending boot USB metadata before asynchronous rollback finishes
/// so a reset requested during rollback still preserves the pending USB list
/// for the termination handler's relaunch.
static inline void VIMHandleInitialNetworkLinkDownFailure(
    NSError *linkError,
    NSArray<NSDictionary *> *pendingBootUSB,
    BOOL (^isResetPending)(void),
    void (^abortBootDevices)(NSArray<NSDictionary *> *bootList,void (^done)(void)),
    void (^abortStartup)(NSError *error)) {
    if(isResetPending()) {
        abortStartup(nil);
        return;
    }
    NSArray<NSDictionary *> *bootList=[pendingBootUSB copy];
    if(bootList.count) {
        abortBootDevices(bootList,^{
            abortStartup(linkError);
        });
    } else {
        abortStartup(linkError);
    }
}

/// Execute the preserved-USB storage preflight and authorization sequence
/// before capture. Any device known to be storage (via preserved metadata or
/// current IOKit snapshots) or exposing mounted volumes requires positive
/// storage authorization (verifiedStorageAccess=YES) before unmounting or
/// capturing; an empty asynchronous snapshot (NO, nil) fails closed.
static inline void VIMRunPreservedUSBStoragePreflight(
    BOOL knownStorage,
    BOOL (^isAlive)(void),
    NSDictionary *(^inspectStorage)(NSError **error),
    void (^requestAccess)(void (^reply)(BOOL verifiedStorageAccess,NSError *error)),
    void (^releaseDisks)(void (^reply)(NSError *error)),
    NSError *(^makeStoppedError)(void),
    NSError *(^makeProtectedError)(void),
    NSError *(^makeUnverifiedError)(void),
    void (^onAuthorizedCapture)(void (^releaseRemountedStorage)(void (^done)(NSError *error))),
    void (^onAbort)(NSString *reason)) {
    if(!isAlive()){onAbort(makeStoppedError().localizedDescription);return;}
    __block BOOL storageAuthorized=NO;
    void (^ensureVerifiedStorageAuth)(void (^)(NSError *))=^(void (^next)(NSError *authError)){
        if(!isAlive()){next(makeStoppedError());return;}
        if(storageAuthorized){next(nil);return;}
        requestAccess(^(BOOL verifiedStorageAccess,NSError *accessError){
            if(!isAlive()){next(makeStoppedError());return;}
            if(!accessError&&verifiedStorageAccess) {
                storageAuthorized=YES;
                next(nil);
                return;
            }
            next(accessError?:makeUnverifiedError());
        });
    };
    void (^releaseRemountedStorage)(void (^)(NSError *))=^(void (^done)(NSError *releaseError)){
        if(!isAlive()){done(makeStoppedError());return;}
        NSError *relInfoError=nil;
        NSDictionary *relStorage=inspectStorage(&relInfoError);
        if(!relStorage||[relStorage[@"Protected"] boolValue]) {
            done(relInfoError?:makeProtectedError());
            return;
        }
        // The helper only invokes this callback after observing mounted
        // storage. Never permit a retry capture without verified storage
        // authorization, even if the retry snapshot temporarily sees no
        // mounted volumes.
        ensureVerifiedStorageAuth(^(NSError *authError){
            if(!isAlive()){done(makeStoppedError());return;}
            if(authError){done(authError);return;}
            if([relStorage[@"MountedVolumes"] count]) {
                releaseDisks(^(NSError *unmountError){
                    if(!isAlive()){done(makeStoppedError());return;}
                    done(unmountError);
                });
                return;
            }
            done(nil);
        });
    };
    void (^unmountIfNeededThenCapture)(void)=^{
        if(!isAlive()){onAbort(makeStoppedError().localizedDescription);return;}
        NSError *recheckError=nil;
        NSDictionary *freshStorage=inspectStorage(&recheckError);
        if(!freshStorage||[freshStorage[@"Protected"] boolValue]) {
            onAbort(recheckError.localizedDescription?:makeProtectedError().localizedDescription);
            return;
        }
        BOOL freshIsStorage=([freshStorage[@"StorageInterface"] boolValue]||[freshStorage[@"Disks"] count]>0);
        if([freshStorage[@"MountedVolumes"] count]) {
            ensureVerifiedStorageAuth(^(NSError *authError){
                if(!isAlive()){onAbort(makeStoppedError().localizedDescription);return;}
                if(authError){onAbort(authError.localizedDescription?:@"access denied");return;}
                releaseDisks(^(NSError *unmountError){
                    if(!isAlive()){onAbort(makeStoppedError().localizedDescription);return;}
                    if(unmountError){onAbort(unmountError.localizedDescription?:@"unmount failed");return;}
                    onAuthorizedCapture(releaseRemountedStorage);
                });
            });
            return;
        }
        if((knownStorage||freshIsStorage)&&!storageAuthorized) {
            ensureVerifiedStorageAuth(^(NSError *authError){
                if(!isAlive()){onAbort(makeStoppedError().localizedDescription);return;}
                if(authError){onAbort(authError.localizedDescription?:@"access denied");return;}
                onAuthorizedCapture(releaseRemountedStorage);
            });
            return;
        }
        onAuthorizedCapture(releaseRemountedStorage);
    };
    NSError *infoError=nil;
    NSDictionary *storage=inspectStorage(&infoError);
    if(!storage||[storage[@"Protected"] boolValue]) {
        onAbort(infoError.localizedDescription?:makeProtectedError().localizedDescription);
        return;
    }
    if(knownStorage||[storage[@"StorageInterface"] boolValue]||[storage[@"Disks"] count]) {
        ensureVerifiedStorageAuth(^(NSError *accessError){
            if(!isAlive()){onAbort(makeStoppedError().localizedDescription);return;}
            if(accessError){onAbort(accessError.localizedDescription?:@"access denied");return;}
            unmountIfNeededThenCapture();
        });
        return;
    }
    unmountIfNeededThenCapture();
}

/// Coordinate exiting RUN_STATE_PRELAUNCH (-S) with bounded recovery.
/// Guarantees:
///  - Never replays cont unless query-status explicitly confirmed prelaunch.
///  - Failed reconnect or query-status probes always clear confirmedPaused so
///    uncertain guests are never re-sent cont or force-terminated.
///  - Unexpected run states (io-error, paused, malformed) fail into
///    onUncertainFailure without force-terminating.
static inline void VIMCoordinatePausedStartup(
    BOOL networkDisconnected,
    NSUInteger remainingAttempts,
    BOOL confirmedPaused,
    BOOL (^isAlive)(void),
    BOOL (^isStopping)(void),
    BOOL (^isControlReady)(void),
    void (^reconnect)(void (^done)(NSError *error)),
    void (^reconcileBootUSB)(void (^done)(BOOL transportUncertain)),
    void (^executeCommand)(NSString *command,void (^done)(id result,NSError *error)),
    void (^applyLinkDown)(void (^done)(NSError *error)),
    void (^scheduleRetry)(void (^work)(void)),
    NSError *(^makeUnconfirmedError)(void),
    NSError *(^makeReconcileInterruptedError)(void),
    NSError *(^makeUnexpectedStateError)(NSString *runState),
    void (^onGuestRunning)(void),
    void (^onAbortPrelaunch)(NSError *error),
    void (^onUncertainFailure)(NSError *error)) {
    if(!isAlive())return;
    void (^recoverStartup)(NSError *,BOOL)=^(NSError *lastError,BOOL stillConfirmedPaused){
        if(!isAlive())return;
        if(remainingAttempts==0||isStopping()) {
            if(stillConfirmedPaused)onAbortPrelaunch(isStopping()?nil:lastError);
            else onUncertainFailure(isStopping()?nil:lastError);
            return;
        }
        scheduleRetry(^{
            if(!isAlive())return;
            if(isStopping()) {
                if(stillConfirmedPaused)onAbortPrelaunch(nil);
                else onUncertainFailure(nil);
                return;
            }
            void (^probeStatus)(void)=^{
                if(!isAlive())return;
                executeCommand(@"query-status",^(id statusResult,NSError *statusError){
                    if(!isAlive())return;
                    if(statusError) {
                        // A failed status probe invalidates any prior
                        // prelaunch confirmation: keep probing without issuing
                        // a duplicate cont or force-terminating.
                        VIMCoordinatePausedStartup(networkDisconnected,remainingAttempts-1,NO,
                            isAlive,isStopping,isControlReady,reconnect,reconcileBootUSB,executeCommand,
                            applyLinkDown,scheduleRetry,makeUnconfirmedError,makeReconcileInterruptedError,
                            makeUnexpectedStateError,onGuestRunning,onAbortPrelaunch,onUncertainFailure);
                        return;
                    }
                    VIMStartupProbeDisposition disposition=VIMClassifyStartupQueryStatus(statusResult);
                    if(disposition==VIMStartupProbeDispositionRunning) {
                        onGuestRunning();
                        return;
                    }
                    if(disposition!=VIMStartupProbeDispositionConfirmedPrelaunch) {
                        NSString *runState=[statusResult isKindOfClass:NSDictionary.class]&&[statusResult[@"status"] isKindOfClass:NSString.class]?statusResult[@"status"]:@"unknown";
                        onUncertainFailure(makeUnexpectedStateError(runState));
                        return;
                    }
                    if(isStopping()){onAbortPrelaunch(nil);return;}
                    if(networkDisconnected) {
                        applyLinkDown(^(NSError *linkError){
                            if(!isAlive())return;
                            if(isStopping()){onAbortPrelaunch(nil);return;}
                            if(linkError){onAbortPrelaunch(linkError);return;}
                            VIMCoordinatePausedStartup(networkDisconnected,remainingAttempts-1,YES,
                                isAlive,isStopping,isControlReady,reconnect,reconcileBootUSB,executeCommand,
                                applyLinkDown,scheduleRetry,makeUnconfirmedError,makeReconcileInterruptedError,
                                makeUnexpectedStateError,onGuestRunning,onAbortPrelaunch,onUncertainFailure);
                        });
                    } else {
                        VIMCoordinatePausedStartup(networkDisconnected,remainingAttempts-1,YES,
                            isAlive,isStopping,isControlReady,reconnect,reconcileBootUSB,executeCommand,
                            applyLinkDown,scheduleRetry,makeUnconfirmedError,makeReconcileInterruptedError,
                            makeUnexpectedStateError,onGuestRunning,onAbortPrelaunch,onUncertainFailure);
                    }
                });
            };
            if(isControlReady()) {
                probeStatus();
            } else {
                reconnect(^(NSError *reconnError){
                    if(!isAlive())return;
                    if(reconnError) {
                        // Failed reconnect leaves guest run state unverified;
                        // drop confirmedPaused so retries keep probing instead
                        // of reissuing cont or force-terminating.
                        VIMCoordinatePausedStartup(networkDisconnected,remainingAttempts-1,NO,
                            isAlive,isStopping,isControlReady,reconnect,reconcileBootUSB,executeCommand,
                            applyLinkDown,scheduleRetry,makeUnconfirmedError,makeReconcileInterruptedError,
                            makeUnexpectedStateError,onGuestRunning,onAbortPrelaunch,onUncertainFailure);
                        return;
                    }
                    probeStatus();
                });
            }
        });
    };
    if(!confirmedPaused) {
        recoverStartup(makeUnconfirmedError(),NO);
        return;
    }
    if(isStopping()) {
        onAbortPrelaunch(nil);
        return;
    }
    reconcileBootUSB(^(BOOL transportUncertain){
        if(!isAlive())return;
        if(isStopping()) {
            onAbortPrelaunch(nil);
            return;
        }
        if(transportUncertain) {
            recoverStartup(makeReconcileInterruptedError(),YES);
            return;
        }
        executeCommand(@"cont",^(id result,NSError *contError){
            if(!isAlive())return;
            if(contError) {
                recoverStartup(contError,VIMStartupContErrorKeepsConfirmedPrelaunch(contError));
                return;
            }
            if(![result isKindOfClass:NSDictionary.class]) {
                recoverStartup(makeUnconfirmedError(),NO);
                return;
            }
            onGuestRunning();
        });
    });
}

/// Host USB devices that can be offered to a running guest. Bus and Address
/// match libusb's Darwin numbering (locationID >> 24 and "USB Address"), which
/// QEMU's usb-host device uses. Hubs and the Mac's own built-in devices are
/// omitted: they cannot be captured, and capturing them would be harmful.
static inline NSArray<NSDictionary *> *VIMHostUSBDevices(void) {
    NSMutableArray *devices=[NSMutableArray array];
    io_iterator_t iterator=IO_OBJECT_NULL;
    // IOKit documents NULL as the default port; the named synonym is 12+.
    if(IOServiceGetMatchingServices(MACH_PORT_NULL,IOServiceMatching("IOUSBHostDevice"),&iterator)!=KERN_SUCCESS)return devices;
    for(io_service_t service;(service=IOIteratorNext(iterator));IOObjectRelease(service)) {
        CFMutableDictionaryRef raw=NULL;
        if(IORegistryEntryCreateCFProperties(service,&raw,kCFAllocatorDefault,0)!=KERN_SUCCESS||!raw)continue;
        NSDictionary *p=CFBridgingRelease(raw);
        NSNumber *vendor=p[@"idVendor"],*product=p[@"idProduct"],*location=p[@"locationID"],*address=p[@"USB Address"],*cls=p[@"bDeviceClass"];
        if(![vendor isKindOfClass:NSNumber.class]||![product isKindOfClass:NSNumber.class]||
           ![location isKindOfClass:NSNumber.class]||![address isKindOfClass:NSNumber.class])continue;
        if(cls.integerValue==9)continue; // Hub.
        if(VIMUSBIsInternal(service))continue;
        NSString *name=p[@"USB Product Name"]?:p[@"kUSBProductString"];
        NSString *maker=p[@"USB Vendor Name"]?:p[@"kUSBVendorString"];
        NSString *serial=VIMUSBTrimmedStringProperty(p[@"USB Serial Number"]?:p[@"kUSBSerialNumberString"]);
        NSNumber *release=[p[@"bcdDevice"] isKindOfClass:NSNumber.class]?p[@"bcdDevice"]:@0;
        uint64_t entryID=0;
        if(IORegistryEntryGetRegistryEntryID(service,&entryID)!=KERN_SUCCESS)entryID=0;
        if(![name isKindOfClass:NSString.class]||!name.length)
            name=[NSString stringWithFormat:@"USB Device %04X:%04X",vendor.unsignedIntValue,product.unsignedIntValue];
        // Device class is often zero: mass storage is declared by an interface.
        // Read registry metadata only; enumeration must not capture/open it.
        BOOL storage=cls.integerValue==8;io_iterator_t interfaces=IO_OBJECT_NULL;
        if(IORegistryEntryCreateIterator(service,kIOServicePlane,kIORegistryIterateRecursively,&interfaces)==KERN_SUCCESS) {
            for(io_registry_entry_t child;(child=IOIteratorNext(interfaces));IOObjectRelease(child)) {
                if(!IOObjectConformsTo(child,"IOUSBHostInterface"))continue;
                NSNumber *interfaceClass=CFBridgingRelease(IORegistryEntryCreateCFProperty(child,CFSTR("bInterfaceClass"),NULL,0));
                if(interfaceClass.unsignedIntValue==8)storage=YES;
            }IOObjectRelease(interfaces);
        }
        uint32_t loc=location.unsignedIntValue;
        [devices addObject:@{@"Name":name,@"Vendor":[maker isKindOfClass:NSString.class]?maker:@"",
            @"VendorID":vendor,@"ProductID":product,@"LocationID":@(loc),
            @"SerialNumber":serial,@"DeviceRelease":release,@"RegistryEntryID":@(entryID),
            @"Bus":@(loc>>24),@"Address":address,
            @"ConnectionSpeed":[p[@"USBSpeed"] isKindOfClass:NSNumber.class]?p[@"USBSpeed"]:@0,
            @"StorageInterface":@(storage),
            @"Identifier":[NSString stringWithFormat:@"usb%08x",loc]}];
    }
    IOObjectRelease(iterator);
    [devices sortUsingDescriptors:@[[NSSortDescriptor sortDescriptorWithKey:@"Name" ascending:YES selector:@selector(localizedCaseInsensitiveCompare:)]]];
    return devices;
}
