// Included in test-sharing-settings.m so the same instrumentation covers
// Settings rendering, service actions, ordinary publication and launch.
@interface VIMConfigurationSheet : NSWindowController
@property(readonly) BOOL (^save)(NSWindow *);
@end
@interface VIMConfigurationWindow (ForwardingProbe)
- (void)toggleAdvancedSharing:(id)sender;
@end
@interface ForwardingEditor : VIMConfigurationWindow
@property VIMConfigurationSheet *sheet;
@end
@implementation ForwardingEditor
- (void)presentEditor:(VIMConfigurationSheet *)sheet { self.sheet = sheet; }
@end

static NSTextField *PortField(NSView *view) {
    if ([view isKindOfClass:NSTextField.class] && [(NSTextField *)view isEditable]) return (NSTextField *)view;
    for (NSView *child in view.subviews) {
        NSTextField *field = PortField(child);
        if (field) return field;
    }
    return nil;
}

static BOOL CheckForwardingSettings(void) {
    WindowsSharingFixture *fixture = [[WindowsSharingFixture alloc] initWithMachineClass:SharingMachine.class
        legacyOnly:YES locked:YES configure:^(NSMutableDictionary *config) {
            [config removeObjectsForKeys:ForwardingKeys()];
        }];
    RuleTrace trace = {0};
    BOOL ok = YES;
    @try {
        activeTrace = &trace;
        SharingMachine *machine = (SharingMachine *)fixture.machine;
        ForwardingEditor *editor = [[ForwardingEditor alloc] initWithMachine:machine];
        editor.section = @"Sharing";
        editor.hardwareIndex = 1;
        [editor render];
        SendButton(editor.fields[@"SSHEnabled"], YES);
        ok &= [machine.submitted isEqual:@{@"SSHEnabled":@NO}] && machine.attempts == 1;
        [editor close];

        NSError *error = nil;
        ok &= [machine rename:@"Renamed" error:&error];
        [fixture unlock];
        ok &= [machine applyPendingChanges:&error] && [machine.name isEqual:@"Renamed"];
        ok &= [machine saveSettings:@{@"CPUCount":@3} error:&error];
        VIMMachine *scan = [VIMMachine loadURL:machine.URL error:&error];
        ok &= [scan applyPendingChanges:&error] && !scan.configuration[@"SSHPort"] &&
              !scan.configuration[@"FileSharingPort"] && !scan.configuration[@"FileSharingEnabled"] &&
              [scan.configuration[@"SSHEnabled"] isEqual:@NO] && trace.portLookups == 0;
        // A late pending custom assignment must be included before generating
        // the missing SSH default, even for an opted-out service.
        NSDictionary *pending = @{@"Settings":@{@"FileSharingPort":@2222}};
        ok &= [pending writeToURL:PendingURL(scan.URL) atomically:YES];
        ok &= [scan prepareConfigurationForLaunch:&error] && trace.portLookups == 1;
        NSDictionary *first = scan.configuration;
        ok &= [first[@"SSHEnabled"] isEqual:@NO] && [first[@"FileSharingEnabled"] isEqual:@YES] &&
              [first[@"SSHPort"] integerValue] >= 1024 && [first[@"FileSharingPort"] isEqual:@2222] &&
              ![first[@"SSHPort"] isEqual:first[@"FileSharingPort"]];
        ok &= [scan prepareConfigurationForLaunch:&error] && [scan.configuration isEqual:first] && trace.portLookups == 1;
    } @finally {
        activeTrace = NULL;
        [fixture tearDown];
    }

    fixture = [[WindowsSharingFixture alloc] initWithMachineClass:SharingMachine.class
        legacyOnly:NO locked:YES configure:^(NSMutableDictionary *config) {
            [config removeObjectsForKeys:@[@"SSHPort", @"FileSharingPort"]];
        }];
    @try {
        trace = (RuleTrace){0};
        activeTrace = &trace;
        SharingMachine *machine = (SharingMachine *)fixture.machine;
        ForwardingEditor *editor = [[ForwardingEditor alloc] initWithMachine:machine];
        editor.section = @"Sharing";
        editor.hardwareIndex = 0;
        [editor toggleAdvancedSharing:nil];
        NSTextField *field = PortField(editor.sheet.window.contentView);
        ok &= field.integerValue >= 1024 && trace.portLookups == 1;
        ok &= editor.sheet.save(editor.sheet.window) && machine.attempts == 0;
        field.stringValue = @"2222"; // Reserve SSH's first candidate for file sharing.
        ok &= editor.sheet.save(editor.sheet.window) && [machine.submitted isEqual:@{@"FileSharingPort":@2222}];
        [editor toggleAdvancedSharing:nil];
        ok &= PortField(editor.sheet.window.contentView).integerValue == 2222 && trace.portLookups == 1;
        editor.hardwareIndex = 1;
        [editor render];
        SendButton(editor.fields[@"SSHEnabled"], YES);
        NSNumber *port = machine.submitted[@"SSHPort"];
        ok &= [port integerValue] >= 1024 && ![port isEqual:@2222] && machine.submitted.count == 2 &&
              [machine.submitted[@"SSHEnabled"] isEqual:@YES] && trace.portLookups == 2;
        SendButton(editor.fields[@"SSHEnabled"], YES);
        ok &= [machine.submitted isEqual:@{@"SSHEnabled":@NO}];
        SendButton(editor.fields[@"SSHEnabled"], YES);
        ok &= [machine.submitted isEqual:@{@"SSHEnabled":@YES}] && trace.portLookups == 2;
        [editor close];
        [fixture unlock];
        ok &= [machine prepareConfigurationForLaunch:nil] && trace.portLookups == 2 &&
              [machine.configuration[@"SSHPort"] isEqual:port] && [machine.configuration[@"FileSharingPort"] isEqual:@2222] &&
              [machine.configuration[@"FileSharingEnabled"] isEqual:@NO];
    } @finally {
        activeTrace = NULL;
        [fixture tearDown];
    }
    printf("%s: deferred forwarding discovery, targeted service edits and one-time prelaunch defaults\n", ok ? "PASS" : "FAIL");
    return ok;
}
