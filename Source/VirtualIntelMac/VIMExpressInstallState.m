#import "VIMExpressInstallState.h"
#import "VIMGuestFamilies.h"
#import "VIMWindowsProfiles.h"

NSString *const VIMExpressPhaseBootingInstaller = @"booting_installer";
NSString *const VIMExpressPhaseInstallingWindows = @"installing_windows";
NSString *const VIMExpressPhaseSpecialize = @"specialize";
NSString *const VIMExpressPhaseOOBE = @"oobe";
NSString *const VIMExpressPhaseInstallingUpdates = @"installing_updates";
NSString *const VIMExpressPhaseInstallingDrivers = @"installing_drivers";
NSString *const VIMExpressPhaseEnablingAero = @"enabling_aero";
NSString *const VIMExpressPhaseRebooting = @"rebooting";
NSString *const VIMExpressPhaseReady = @"ready";
NSString *const VIMExpressPhaseError = @"error";

NSString *const VIMExpressStepInstallingWindows = @"installing_windows";
NSString *const VIMExpressStepInstallingUpdates = @"installing_updates";
NSString *const VIMExpressStepInstallingDrivers = @"installing_drivers";
NSString *const VIMExpressStepEnablingAero = @"enabling_aero";
NSString *const VIMExpressStepReady = @"ready";

NSString *const VIMExpressStallReasonBootTimeout = @"boot_timeout";
NSString *const VIMExpressStallReasonWinPEFreeze = @"winpe_freeze";
NSString *const VIMExpressStallReasonAeroTimeout = @"aero_timeout";

static const NSInteger kVIMExpressStateSchemaVersion = 1;

@implementation VIMExpressStepItem
- (instancetype)initWithStepID:(NSString *)stepID
                        status:(VIMExpressStepStatus)status
                        detail:(nullable NSString *)detail
                     stepIndex:(NSInteger)stepIndex
                    totalSteps:(NSInteger)totalSteps
                progressAnchor:(double)progressAnchor {
    if ((self = [super init])) {
        _stepID = [stepID copy];
        _status = status;
        _detail = [detail copy];
        _stepIndex = stepIndex;
        _totalSteps = totalSteps;
        _progressAnchor = (isfinite(progressAnchor) ? MAX(0.0, MIN(1.0, progressAnchor)) : 0.0);
    }
    return self;
}

- (instancetype)initWithStepID:(NSString *)stepID
                        status:(VIMExpressStepStatus)status
                        detail:(nullable NSString *)detail
                     stepIndex:(NSInteger)stepIndex
                    totalSteps:(NSInteger)totalSteps {
    return [self initWithStepID:stepID
                         status:status
                         detail:detail
                      stepIndex:stepIndex
                     totalSteps:totalSteps
                 progressAnchor:0.0];
}
@end

static NSInteger VIMExpressPhaseRank(NSString * _Nullable phase) {
    if ([phase isEqualToString:VIMExpressPhaseBootingInstaller]) return 0;
    if ([phase isEqualToString:VIMExpressPhaseInstallingWindows]) return 1;
    if ([phase isEqualToString:VIMExpressPhaseSpecialize]) return 2;
    if ([phase isEqualToString:VIMExpressPhaseOOBE]) return 3;
    if ([phase isEqualToString:VIMExpressPhaseInstallingUpdates]) return 4;
    if ([phase isEqualToString:VIMExpressPhaseInstallingDrivers]) return 5;
    if ([phase isEqualToString:VIMExpressPhaseEnablingAero]) return 6;
    if ([phase isEqualToString:VIMExpressPhaseReady]) return 7;
    return -1;
}

static NSString *VIMExpressCanonicalPhase(NSString * _Nullable raw) {
    NSString *p = [[raw ?: @"" stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] lowercaseString];
    if ([p isEqualToString:VIMExpressPhaseBootingInstaller]) return VIMExpressPhaseBootingInstaller;
    if ([p isEqualToString:VIMExpressPhaseInstallingWindows]) return VIMExpressPhaseInstallingWindows;
    if ([p isEqualToString:VIMExpressPhaseSpecialize]) return VIMExpressPhaseSpecialize;
    if ([p isEqualToString:VIMExpressPhaseOOBE]) return VIMExpressPhaseOOBE;
    if ([p isEqualToString:VIMExpressPhaseInstallingUpdates]) return VIMExpressPhaseInstallingUpdates;
    if ([p isEqualToString:VIMExpressPhaseInstallingDrivers]) return VIMExpressPhaseInstallingDrivers;
    if ([p isEqualToString:VIMExpressPhaseEnablingAero]) return VIMExpressPhaseEnablingAero;
    if ([p isEqualToString:VIMExpressPhaseRebooting]) return VIMExpressPhaseRebooting;
    if ([p isEqualToString:VIMExpressPhaseReady]) return VIMExpressPhaseReady;
    if ([p isEqualToString:VIMExpressPhaseError]) return VIMExpressPhaseError;
    return @"";
}

static NSString *VIMExpressTimelineStepForPhase(NSString *phase) {
    if ([phase isEqualToString:VIMExpressPhaseInstallingUpdates]) return VIMExpressStepInstallingUpdates;
    if ([phase isEqualToString:VIMExpressPhaseInstallingDrivers]) return VIMExpressStepInstallingDrivers;
    if ([phase isEqualToString:VIMExpressPhaseEnablingAero]) return VIMExpressStepEnablingAero;
    if ([phase isEqualToString:VIMExpressPhaseReady]) return VIMExpressStepReady;
    return VIMExpressStepInstallingWindows;
}

@interface VIMExpressInstallState ()
@property(nonatomic, strong) NSURL *fileURL;
@property(nonatomic, assign) NSInteger schemaVersion;
/// Tracks the last non-error logical phase so the timeline highlights the exact failed step.
@property(nonatomic, copy) NSString *lastLogicalPhase;
@end

@implementation VIMExpressInstallState

+ (NSURL *)stateURLForMachineURL:(NSURL *)machineURL {
    return [[machineURL URLByAppendingPathComponent:@"State" isDirectory:YES]
            URLByAppendingPathComponent:@"ExpressInstall.plist"];
}

+ (nullable NSString *)canonicalPathForISO:(nullable NSString *)path {
    if (!path.length) return nil;
    return [[NSURL fileURLWithPath:path] URLByResolvingSymlinksInPath].path;
}

- (instancetype)initWithFileURL:(NSURL *)fileURL {
    if ((self = [super init])) {
        _fileURL = fileURL;
        _schemaVersion = kVIMExpressStateSchemaVersion;
        _phase = VIMExpressPhaseBootingInstaller;
        _lastLogicalPhase = VIMExpressPhaseBootingInstaller;
        _substatus = @"";
        _highWaterProgress = 0.05;
        _keepAutoLogon = YES;
        _lastError = @"";
        _stallReason = @"";
        _lastUpdatedUTC = NSDate.date;
    }
    return self;
}

+ (instancetype)initialStateForMachineURL:(NSURL *)machineURL
                           expectsUpdates:(BOOL)expectsUpdates
                        stagedUpdateCount:(NSInteger)stagedUpdateCount
                              expectsAero:(BOOL)expectsAero
                            keepAutoLogon:(BOOL)keepAutoLogon
                              hasPassword:(BOOL)hasPassword
                     originalInstallerISO:(nullable NSString *)originalInstallerISO {
    VIMExpressInstallState *state = [[self alloc] initWithFileURL:[self stateURLForMachineURL:machineURL]];
    state.expectsUpdates = expectsUpdates;
    state.stagedUpdateCount = MAX((NSInteger)0, stagedUpdateCount);
    state.expectsAero = expectsAero;
    state.keepAutoLogon = keepAutoLogon;
    state.hasPassword = hasPassword;
    state.originalInstallerISO = [self canonicalPathForISO:originalInstallerISO];
    state.phase = VIMExpressPhaseBootingInstaller;
    state.lastLogicalPhase = VIMExpressPhaseBootingInstaller;
    state.highWaterProgress = 0.05;
    state.lastUpdatedUTC = NSDate.date;
    return state;
}

+ (nullable instancetype)loadForMachineURL:(NSURL *)machineURL
                             configuration:(NSDictionary<NSString *, id> *)configuration {
    if (!machineURL.isFileURL) return nil;
    NSString *guest = [configuration[@"Guest"] isKindOfClass:NSString.class] ? configuration[@"Guest"] : @"";
    if (!VIMIsWindowsGuest(guest)) return nil;
    NSString *installState = [configuration[@"InstallState"] isKindOfClass:NSString.class] ? configuration[@"InstallState"] : @"";
    if (![installState isEqualToString:@"express-installing"]) return nil;

    // NT 5.x (Windows 2000 / XP) uses WINNT.SIF floppy and does not use the WIM Express Overlay (§2.1).
    NSInteger cfgBuild = [configuration[@"GuestBuild"] respondsToSelector:@selector(integerValue)] ? [configuration[@"GuestBuild"] integerValue] : 0;
    BOOL hasExpressISO = [configuration[@"ExpressSetupISO"] isKindOfClass:NSString.class] && [(NSString *)configuration[@"ExpressSetupISO"] length] > 0;
    BOOL hasExpressFloppy = [configuration[@"ExpressFloppy"] isKindOfClass:NSString.class] && [(NSString *)configuration[@"ExpressFloppy"] length] > 0;
    BOOL isNT5 = [guest isEqualToString:@"winxp"] || [guest isEqualToString:@"win2k"] ||
                 (cfgBuild > 0 && cfgBuild < 6000) ||
                 (hasExpressFloppy && !hasExpressISO);
    if (isNT5) return nil;

    NSURL *url = [self stateURLForMachineURL:machineURL];
    NSData *data = [NSData dataWithContentsOfURL:url];
    if (data.length > 0) {
        id plist = [NSPropertyListSerialization propertyListWithData:data options:NSPropertyListImmutable format:NULL error:NULL];
        if ([plist isKindOfClass:NSDictionary.class]) {
            NSDictionary *d = (NSDictionary *)plist;
            VIMExpressInstallState *s = [[self alloc] initWithFileURL:url];
            NSString *p = VIMExpressCanonicalPhase([d[@"Phase"] isKindOfClass:NSString.class] ? d[@"Phase"] : nil);
            if (!p.length || [p isEqualToString:VIMExpressPhaseRebooting]) p = VIMExpressPhaseBootingInstaller;
            s.phase = p;
            if (![p isEqualToString:VIMExpressPhaseError]) s.lastLogicalPhase = p;
            else {
                NSString *lp = VIMExpressCanonicalPhase([d[@"LastLogicalPhase"] isKindOfClass:NSString.class] ? d[@"LastLogicalPhase"] : nil);
                s.lastLogicalPhase = (lp.length && VIMExpressPhaseRank(lp) >= 0) ? lp : VIMExpressPhaseInstallingWindows;
            }
            s.substatus = [d[@"Substatus"] isKindOfClass:NSString.class] ? d[@"Substatus"] : @"";
            s.stepIndex = [d[@"StepIndex"] isKindOfClass:NSNumber.class] ? MAX((NSInteger)0, [d[@"StepIndex"] integerValue]) : 0;
            s.totalSteps = [d[@"TotalSteps"] isKindOfClass:NSNumber.class] ? MAX((NSInteger)0, [d[@"TotalSteps"] integerValue]) : 0;
            double hwp = [d[@"HighWaterProgress"] isKindOfClass:NSNumber.class] ? [d[@"HighWaterProgress"] doubleValue] : 0.05;
            if (!isfinite(hwp) || hwp < 0.0) hwp = 0.0;
            if (hwp > 1.0) hwp = 1.0;
            s.highWaterProgress = hwp;
            s.rebootCount = [d[@"RebootCount"] isKindOfClass:NSNumber.class] ? MAX((NSInteger)0, [d[@"RebootCount"] integerValue]) : 0;
            s.inRebootTransition = [d[@"InRebootTransition"] isKindOfClass:NSNumber.class] ? [d[@"InRebootTransition"] boolValue] : NO;
            s.expectsUpdates = [d[@"ExpectsUpdates"] isKindOfClass:NSNumber.class] ? [d[@"ExpectsUpdates"] boolValue] : NO;
            s.stagedUpdateCount = [d[@"StagedUpdateCount"] isKindOfClass:NSNumber.class] ? MAX((NSInteger)0, [d[@"StagedUpdateCount"] integerValue]) : 0;
            s.expectsAero = [d[@"ExpectsAero"] isKindOfClass:NSNumber.class] ? [d[@"ExpectsAero"] boolValue] : NO;
            s.keepAutoLogon = [d[@"KeepAutoLogon"] isKindOfClass:NSNumber.class] ? [d[@"KeepAutoLogon"] boolValue] : YES;
            s.hasPassword = [d[@"HasPassword"] isKindOfClass:NSNumber.class] ? [d[@"HasPassword"] boolValue] : NO;
            s.isoStagedOnGuest = [d[@"ISOStagedOnGuest"] isKindOfClass:NSNumber.class] ? [d[@"ISOStagedOnGuest"] boolValue] : NO;
            NSString *origISO = [d[@"OriginalInstallerISO"] isKindOfClass:NSString.class] ? d[@"OriginalInstallerISO"] : nil;
            s.originalInstallerISO = origISO.length ? [self canonicalPathForISO:origISO] : nil;
            s.manualTakeover = [d[@"ManualTakeover"] isKindOfClass:NSNumber.class] ? [d[@"ManualTakeover"] boolValue] : NO;
            s.userDismissedOverlay = [d[@"UserDismissedOverlay"] isKindOfClass:NSNumber.class] ? [d[@"UserDismissedOverlay"] boolValue] : NO;
            double acc = [d[@"AccumulatedActiveSeconds"] isKindOfClass:NSNumber.class] ? [d[@"AccumulatedActiveSeconds"] doubleValue] : 0.0;
            s.accumulatedActiveSeconds = (isfinite(acc) && acc >= 0.0) ? acc : 0.0;
            if ([d[@"LastUpdatedUTC"] isKindOfClass:NSDate.class]) {
                s.lastUpdatedUTC = d[@"LastUpdatedUTC"];
            } else if ([d[@"LastUpdatedUTC"] isKindOfClass:NSString.class]) {
                NSISO8601DateFormatter *fmt = [NSISO8601DateFormatter new];
                s.lastUpdatedUTC = [fmt dateFromString:d[@"LastUpdatedUTC"]] ?: NSDate.date;
            }
            s.lastError = [d[@"LastError"] isKindOfClass:NSString.class] ? d[@"LastError"] : @"";
            s.aeroFallback = [d[@"AeroFallback"] isKindOfClass:NSNumber.class] ? [d[@"AeroFallback"] boolValue] : NO;
            return s;
        }
    }

    // CLI-created VM compatibility (§5.2): synthesize initial state from Machine.plist.
    NSUInteger resolvedBuild = (cfgBuild > 0) ? (NSUInteger)cfgBuild : VIMWindowsResolveNTVersion(guest, configuration).build;
    BOOL expectsAero = VIMWindowsShouldEnableAeroForEdition(guest, resolvedBuild, nil, NO);
    NSString *optical = [configuration[@"OpticalMedia"] isKindOfClass:NSString.class] ? configuration[@"OpticalMedia"] : nil;
    return [self initialStateForMachineURL:machineURL
                            expectsUpdates:NO
                         stagedUpdateCount:0
                               expectsAero:expectsAero
                             keepAutoLogon:YES
                               hasPassword:NO
                      originalInstallerISO:optical];
}

- (NSDictionary<NSString *, id> *)serializedDictionary {
    NSISO8601DateFormatter *fmt = [NSISO8601DateFormatter new];
    NSString *ts = [fmt stringFromDate:(self.lastUpdatedUTC ?: NSDate.date)] ?: @"";
    NSMutableDictionary<NSString *, id> *dict = [@{
        @"SchemaVersion": @(self.schemaVersion),
        @"Phase": self.phase ?: VIMExpressPhaseBootingInstaller,
        @"LastLogicalPhase": self.lastLogicalPhase ?: VIMExpressPhaseBootingInstaller,
        @"Substatus": self.substatus ?: @"",
        @"StepIndex": @(MAX((NSInteger)0, self.stepIndex)),
        @"TotalSteps": @(MAX((NSInteger)0, self.totalSteps)),
        @"HighWaterProgress": @(MAX(0.0, MIN(1.0, self.highWaterProgress))),
        @"RebootCount": @(MAX((NSInteger)0, self.rebootCount)),
        @"InRebootTransition": @(self.inRebootTransition),
        @"ExpectsUpdates": @(self.expectsUpdates),
        @"StagedUpdateCount": @(MAX((NSInteger)0, self.stagedUpdateCount)),
        @"ExpectsAero": @(self.expectsAero),
        @"KeepAutoLogon": @(self.keepAutoLogon),
        @"HasPassword": @(self.hasPassword),
        @"ISOStagedOnGuest": @(self.isoStagedOnGuest),
        @"ManualTakeover": @(self.manualTakeover),
        @"UserDismissedOverlay": @(self.userDismissedOverlay),
        @"AccumulatedActiveSeconds": @(MAX(0.0, self.accumulatedActiveSeconds)),
        @"LastUpdatedUTC": ts,
        @"LastError": self.lastError ?: @"",
        @"AeroFallback": @(self.aeroFallback),
    } mutableCopy];
    if (self.originalInstallerISO.length) {
        dict[@"OriginalInstallerISO"] = self.originalInstallerISO;
    }
    return [dict copy];
}

- (BOOL)saveWithError:(NSError * _Nullable * _Nullable)error {
    if (!self.fileURL.isFileURL) return NO;
    self.lastUpdatedUTC = NSDate.date;
    NSURL *dir = self.fileURL.URLByDeletingLastPathComponent;
    if (![NSFileManager.defaultManager createDirectoryAtURL:dir withIntermediateDirectories:YES attributes:nil error:error]) {
        return NO;
    }
    NSData *data = [NSPropertyListSerialization dataWithPropertyList:[self serializedDictionary]
                                                              format:NSPropertyListXMLFormat_v1_0
                                                             options:0
                                                               error:error];
    if (!data) return NO;
    return [data writeToURL:self.fileURL options:NSDataWritingAtomic error:error];
}

- (BOOL)isActive {
    return !self.userDismissedOverlay && ![self.phase isEqualToString:VIMExpressPhaseReady];
}

- (BOOL)shouldShowOverlay {
    return self.isActive && !self.manualTakeover;
}

- (BOOL)isStalled {
    return self.stallReason.length > 0;
}

- (BOOL)hasError {
    return [self.phase isEqualToString:VIMExpressPhaseError] || self.lastError.length > 0;
}

- (BOOL)allowsWinPEStallDetection {
    return [self.phase isEqualToString:VIMExpressPhaseBootingInstaller] ||
           [self.phase isEqualToString:VIMExpressPhaseInstallingWindows] ||
           [self.phase isEqualToString:VIMExpressPhaseSpecialize] ||
           [self.phase isEqualToString:VIMExpressPhaseOOBE];
}

- (double)progressForPhase:(NSString *)phase stepIndex:(NSInteger)step totalSteps:(NSInteger)total {
    if ([phase isEqualToString:VIMExpressPhaseReady]) return 1.0;
    if ([phase isEqualToString:VIMExpressPhaseBootingInstaller]) return 0.05;

    BOOL upd = self.expectsUpdates;
    BOOL aero = self.expectsAero;
    double frac = 0.35;
    if (total > 0 && step > 0) {
        frac = ((double)MIN(step, total) - 0.5) / (double)total;
        if (frac < 0.05) frac = 0.05;
        if (frac > 0.95) frac = 0.95;
    }

    if (upd && aero) {
        if ([phase isEqualToString:VIMExpressPhaseInstallingWindows]) return 0.10;
        if ([phase isEqualToString:VIMExpressPhaseSpecialize]) return 0.34;
        if ([phase isEqualToString:VIMExpressPhaseOOBE]) return 0.42;
        if ([phase isEqualToString:VIMExpressPhaseInstallingUpdates]) return 0.45 + 0.25 * frac;
        if ([phase isEqualToString:VIMExpressPhaseInstallingDrivers]) return 0.70 + 0.15 * frac;
        if ([phase isEqualToString:VIMExpressPhaseEnablingAero]) return 0.85 + 0.13 * frac;
    } else if (!upd && aero) {
        if ([phase isEqualToString:VIMExpressPhaseInstallingWindows]) return 0.12;
        if ([phase isEqualToString:VIMExpressPhaseSpecialize]) return 0.45;
        if ([phase isEqualToString:VIMExpressPhaseOOBE]) return 0.55;
        if ([phase isEqualToString:VIMExpressPhaseInstallingDrivers]) return 0.60 + 0.22 * frac;
        if ([phase isEqualToString:VIMExpressPhaseEnablingAero]) return 0.82 + 0.16 * frac;
    } else if (upd && !aero) {
        if ([phase isEqualToString:VIMExpressPhaseInstallingWindows]) return 0.10;
        if ([phase isEqualToString:VIMExpressPhaseSpecialize]) return 0.38;
        if ([phase isEqualToString:VIMExpressPhaseOOBE]) return 0.45;
        if ([phase isEqualToString:VIMExpressPhaseInstallingUpdates]) return 0.48 + 0.27 * frac;
        if ([phase isEqualToString:VIMExpressPhaseInstallingDrivers]) return 0.75 + 0.20 * frac;
    } else {
        if ([phase isEqualToString:VIMExpressPhaseInstallingWindows]) return 0.12;
        if ([phase isEqualToString:VIMExpressPhaseSpecialize]) return 0.48;
        if ([phase isEqualToString:VIMExpressPhaseOOBE]) return 0.58;
        if ([phase isEqualToString:VIMExpressPhaseInstallingDrivers]) return 0.60 + 0.34 * frac;
    }
    return self.highWaterProgress;
}

- (void)advanceToPhase:(NSString *)rawPhase
             substatus:(nullable NSString *)substatus
             stepIndex:(NSInteger)stepIndex
            totalSteps:(NSInteger)totalSteps
          errorMessage:(nullable NSString *)errorMessage {
    NSString *phase = VIMExpressCanonicalPhase(rawPhase);
    if (!phase.length) return;
    if ([self.phase isEqualToString:VIMExpressPhaseReady]) return;

    if ([phase isEqualToString:VIMExpressPhaseRebooting]) {
        self.inRebootTransition = YES;
        self.stallReason = @"";
        if (substatus.length) self.substatus = substatus;
        self.lastUpdatedUTC = NSDate.date;
        return;
    }

    if ([phase isEqualToString:VIMExpressPhaseError]) {
        self.phase = VIMExpressPhaseError;
        self.inRebootTransition = NO;
        self.lastError = errorMessage.length ? errorMessage : (substatus.length ? substatus : VIMLocalized(@"express.status.error-reported", @"Express Install reported an error."));
        if (substatus.length) self.substatus = substatus;
        self.lastUpdatedUTC = NSDate.date;
        return;
    }

    // Dynamically turn on step visibility if guest unexpectedly reports updates or aero (e.g. CLI fallback).
    if ([phase isEqualToString:VIMExpressPhaseInstallingUpdates] && !self.expectsUpdates) {
        self.expectsUpdates = YES;
        if (totalSteps > self.stagedUpdateCount) self.stagedUpdateCount = totalSteps;
    }
    if ([phase isEqualToString:VIMExpressPhaseEnablingAero] && !self.expectsAero) {
        self.expectsAero = YES;
    }

    NSInteger curRank = VIMExpressPhaseRank([self.phase isEqualToString:VIMExpressPhaseError] ? self.lastLogicalPhase : self.phase);
    NSInteger newRank = VIMExpressPhaseRank(phase);
    if (newRank < 0) return;

    // Never regress phase backward; allow equal-rank sub-step updates and forward recovery from error.
    if (newRank < curRank) return;

    BOOL progressed = (newRank > curRank) ||
                      (newRank == curRank && stepIndex > self.stepIndex) ||
                      (substatus.length && ![substatus isEqualToString:self.substatus]);

    self.phase = phase;
    self.lastLogicalPhase = phase;
    if (substatus != nil) self.substatus = substatus;
    if (newRank > curRank) {
        self.stepIndex = MAX((NSInteger)0, stepIndex);
        self.totalSteps = MAX((NSInteger)0, totalSteps);
    } else {
        if (stepIndex > 0) self.stepIndex = MAX(self.stepIndex, stepIndex);
        if (totalSteps > 0) self.totalSteps = MAX(self.totalSteps, totalSteps);
    }
    if (errorMessage.length) {
        self.lastError = errorMessage;
    } else if (progressed) {
        self.lastError = @"";
        self.stallReason = @"";
    }
    self.inRebootTransition = NO;

    double candidate = [self progressForPhase:phase stepIndex:self.stepIndex totalSteps:self.totalSteps];
    if (candidate > self.highWaterProgress) {
        self.highWaterProgress = MIN(1.0, candidate);
    }
    self.lastUpdatedUTC = NSDate.date;
}

- (void)applyGuestExpressEvent:(NSDictionary<NSString *, id> *)event {
    if (![event isKindOfClass:NSDictionary.class]) return;
    if ([event[@"staged"] isKindOfClass:NSNumber.class] && [event[@"staged"] boolValue]) {
        self.isoStagedOnGuest = YES;
    }
    NSString *phase = [event[@"phase"] isKindOfClass:NSString.class] ? event[@"phase"] : @"";
    NSString *detail = [event[@"detail"] isKindOfClass:NSString.class] ? event[@"detail"] : nil;
    NSInteger step = [event[@"step"] isKindOfClass:NSNumber.class] ? [event[@"step"] integerValue] : 0;
    NSInteger total = [event[@"total"] isKindOfClass:NSNumber.class] ? [event[@"total"] integerValue] : 0;
    NSString *err = [event[@"error"] isKindOfClass:NSString.class] ? event[@"error"] : nil;
    if (phase.length) {
        // Guest telemetry never flips `phase` directly to `ready` (so VIMSession owns
        // resize settle, guarded Slot 0 eject, cross-fade, and markReadyWithAeroFallback:).
        NSString *canon = VIMExpressCanonicalPhase(phase);
        if ([canon isEqualToString:VIMExpressPhaseReady]) {
            NSString *preReady = self.expectsAero ? VIMExpressPhaseEnablingAero : VIMExpressPhaseInstallingDrivers;
            [self advanceToPhase:preReady substatus:detail stepIndex:step totalSteps:total errorMessage:err];
            if (self.highWaterProgress < 0.98) self.highWaterProgress = 0.98;
        } else {
            [self advanceToPhase:phase substatus:detail stepIndex:step totalSteps:total errorMessage:err];
        }
    }
}

- (void)applyGuestAgentStatusPhase:(nullable NSString *)phase
                            detail:(nullable NSString *)detail
                              step:(NSInteger)step
                        totalSteps:(NSInteger)totalSteps
                          complete:(BOOL)complete
                             error:(nullable NSString *)error {
    if (error.length) {
        [self advanceToPhase:VIMExpressPhaseError substatus:detail stepIndex:step totalSteps:totalSteps errorMessage:error];
        return;
    }
    if (phase.length) {
        NSString *canon = VIMExpressCanonicalPhase(phase);
        if ([canon isEqualToString:VIMExpressPhaseReady]) {
            NSString *preReady = self.expectsAero ? VIMExpressPhaseEnablingAero : VIMExpressPhaseInstallingDrivers;
            [self advanceToPhase:preReady substatus:detail stepIndex:step totalSteps:totalSteps errorMessage:nil];
            if (self.highWaterProgress < 0.98) self.highWaterProgress = 0.98;
        } else {
            [self advanceToPhase:phase substatus:detail stepIndex:step totalSteps:totalSteps errorMessage:nil];
        }
    }
    if (complete && ![self.phase isEqualToString:VIMExpressPhaseReady]) {
        // Keep progress high (0.98) until VIMSession completes resize settle and invokes markReadyWithAeroFallback:.
        if (self.highWaterProgress < 0.98) self.highWaterProgress = 0.98;
        self.inRebootTransition = NO;
        self.stallReason = @"";
        self.lastUpdatedUTC = NSDate.date;
    }
}

- (void)noteGuestArchitectureDetected {
    if ([self.phase isEqualToString:VIMExpressPhaseBootingInstaller]) {
        [self advanceToPhase:VIMExpressPhaseInstallingWindows substatus:nil stepIndex:0 totalSteps:0 errorMessage:nil];
    }
}

- (BOOL)noteInstallerIOActivitySystemWriteBytes:(uint64_t)sysWrBytes
                                 cdromReadBytes:(uint64_t)cdRdBytes {
    static const uint64_t kSysWriteEnterInstallingThreshold = 16ULL * 1024ULL * 1024ULL;   // 16 MiB
    static const uint64_t kCdromReadEnterInstallingThreshold = 128ULL * 1024ULL * 1024ULL; // 128 MiB
    static const double kTypicalWinPEExpansionBytes = 5.5 * 1024.0 * 1024.0 * 1024.0;      // ~5.5 GiB

    BOOL changed = NO;
    if ([self.phase isEqualToString:VIMExpressPhaseBootingInstaller]) {
        if (sysWrBytes >= kSysWriteEnterInstallingThreshold ||
            cdRdBytes >= kCdromReadEnterInstallingThreshold) {
            [self advanceToPhase:VIMExpressPhaseInstallingWindows
                       substatus:nil
                       stepIndex:0
                      totalSteps:0
                    errorMessage:nil];
            changed = YES;
        }
    }
    if ([self.phase isEqualToString:VIMExpressPhaseInstallingWindows] && sysWrBytes > 0) {
        double base = [self progressForPhase:VIMExpressPhaseInstallingWindows stepIndex:0 totalSteps:0];
        double specAnchor = [self progressForPhase:VIMExpressPhaseSpecialize stepIndex:0 totalSteps:0];
        double ceiling = MAX(base, specAnchor - 0.02);
        double frac = (double)sysWrBytes / kTypicalWinPEExpansionBytes;
        if (frac < 0.0) frac = 0.0;
        if (frac > 1.0) frac = 1.0;
        double candidate = base + (ceiling - base) * frac;
        if (candidate > self.highWaterProgress + 0.002) {
            self.highWaterProgress = MIN(ceiling, candidate);
            if (self.stallReason.length > 0) {
                self.stallReason = @"";
            }
            self.lastUpdatedUTC = NSDate.date;
            changed = YES;
        }
    }
    return changed;
}

- (BOOL)clearStallReasonIfActive {
    if (self.stallReason.length > 0) {
        self.stallReason = @"";
        self.lastUpdatedUTC = NSDate.date;
        return YES;
    }
    return NO;
}

- (void)noteRebootTransitionStarted {
    self.rebootCount += 1;
    self.inRebootTransition = YES;
    self.stallReason = @"";
    // Reboot #1 exits WinPE into specialize when guest hasn't emitted specialize yet.
    if ([self.phase isEqualToString:VIMExpressPhaseInstallingWindows] ||
        [self.phase isEqualToString:VIMExpressPhaseBootingInstaller]) {
        double target = [self progressForPhase:VIMExpressPhaseSpecialize stepIndex:0 totalSteps:0];
        self.phase = VIMExpressPhaseSpecialize;
        self.lastLogicalPhase = VIMExpressPhaseSpecialize;
        if (target > self.highWaterProgress) self.highWaterProgress = target;
    }
    self.lastUpdatedUTC = NSDate.date;
}

- (void)noteFirstPostRebootFrameDisplayed {
    if (self.inRebootTransition) {
        self.inRebootTransition = NO;
        self.lastUpdatedUTC = NSDate.date;
    }
}

- (void)accumulateActiveSeconds:(NSTimeInterval)deltaSeconds {
    if (isfinite(deltaSeconds) && deltaSeconds > 0.0) {
        self.accumulatedActiveSeconds += deltaSeconds;
    }
}

- (void)markReadyWithAeroFallback:(BOOL)aeroFallback {
    self.phase = VIMExpressPhaseReady;
    self.lastLogicalPhase = VIMExpressPhaseReady;
    self.highWaterProgress = 1.0;
    self.inRebootTransition = NO;
    self.stallReason = @"";
    self.lastError = @"";
    self.aeroFallback = aeroFallback;
    self.lastUpdatedUTC = NSDate.date;
}

- (double)progressAnchorForStepID:(NSString *)stepID {
    if ([stepID isEqualToString:VIMExpressStepInstallingWindows]) return 0.0;
    if ([stepID isEqualToString:VIMExpressStepReady]) return 1.0;
    BOOL upd = self.expectsUpdates;
    BOOL aero = self.expectsAero;
    if ([stepID isEqualToString:VIMExpressStepInstallingUpdates]) {
        return aero ? 0.45 : 0.48;
    }
    if ([stepID isEqualToString:VIMExpressStepInstallingDrivers]) {
        if (upd && aero) return 0.70;
        if (upd && !aero) return 0.75;
        return 0.60;
    }
    if ([stepID isEqualToString:VIMExpressStepEnablingAero]) {
        return upd ? 0.85 : 0.82;
    }
    return 0.0;
}

- (NSArray<VIMExpressStepItem *> *)timelineSteps {
    NSMutableArray<NSString *> *order = [NSMutableArray arrayWithObject:VIMExpressStepInstallingWindows];
    if (self.expectsUpdates) [order addObject:VIMExpressStepInstallingUpdates];
    [order addObject:VIMExpressStepInstallingDrivers];
    if (self.expectsAero) [order addObject:VIMExpressStepEnablingAero];
    [order addObject:VIMExpressStepReady];

    BOOL isError = [self.phase isEqualToString:VIMExpressPhaseError];
    BOOL isReady = [self.phase isEqualToString:VIMExpressPhaseReady];
    NSString *logical = isError ? (self.lastLogicalPhase ?: VIMExpressPhaseInstallingWindows) : self.phase;
    NSString *activeStepID = VIMExpressTimelineStepForPhase(logical);
    NSUInteger activeIdx = [order indexOfObject:activeStepID];
    if (activeIdx == NSNotFound) activeIdx = 0;

    NSMutableArray<VIMExpressStepItem *> *items = [NSMutableArray arrayWithCapacity:order.count];
    for (NSUInteger i = 0; i < order.count; i++) {
        NSString *sid = order[i];
        VIMExpressStepStatus status = VIMExpressStepStatusPending;
        NSString *detail = nil;
        NSInteger stepIdx = 0;
        NSInteger total = 0;
        if (isReady) {
            status = VIMExpressStepStatusCompleted;
        } else if (i < activeIdx) {
            status = VIMExpressStepStatusCompleted;
        } else if (i == activeIdx) {
            status = isError ? VIMExpressStepStatusFailed : VIMExpressStepStatusActive;
            detail = self.substatus.length ? self.substatus : nil;
            stepIdx = self.stepIndex;
            total = self.totalSteps;
        } else {
            status = VIMExpressStepStatusPending;
        }
        [items addObject:[[VIMExpressStepItem alloc] initWithStepID:sid
                                                             status:status
                                                             detail:detail
                                                          stepIndex:stepIdx
                                                         totalSteps:total
                                                     progressAnchor:[self progressAnchorForStepID:sid]]];
    }
    return [items copy];
}

@end
