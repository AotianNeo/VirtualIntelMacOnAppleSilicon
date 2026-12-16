#import "VIMAlerts.h"
#import "VIMLocalization.h"
#import "VIMMachine.h"
#import <objc/runtime.h>

static char installerIconKey;
void VIMSetAppAlertIcon(NSAlert *alert) {alert.icon=NSApp.applicationIconImage?:[NSImage imageNamed:NSImageNameApplicationIcon];}
void VIMSetInstallerAlertIcon(NSAlert *alert,NSString *guest) {
    alert.icon=[NSImage imageNamed:[guest stringByAppendingString:@"Icon"]]?:NSApp.applicationIconImage;
    objc_setAssociatedObject(alert,&installerIconKey,@YES,OBJC_ASSOCIATION_RETAIN_NONATOMIC);
}

void VIMPresentAlert(NSAlert *alert,NSWindow *window,void (^completion)(NSModalResponse)) {
    NSCAssert(NSThread.isMainThread,@"Alerts belong to the main thread");
    if(!objc_getAssociatedObject(alert,&installerIconKey))VIMSetAppAlertIcon(alert);
    NSWindow *parent=window?:NSApp.keyWindow?:NSApp.mainWindow;
    while(parent.isSheet)parent=parent.sheetParent;
    if(!parent)for(NSWindow *candidate in NSApp.orderedWindows)
        if(candidate.visible&&!candidate.isSheet&&candidate.level==NSNormalWindowLevel){parent=candidate;break;}
    if(parent) {
        if(!parent.visible)[parent makeKeyAndOrderFront:nil];
        [alert beginSheetModalForWindow:parent completionHandler:completion];
    } else {
        NSModalResponse response=[alert runModal];
        // Match sheet completion's asynchronous contract, including quit flows
        // whose initial applicationShouldTerminate call must return first.
        if(completion)dispatch_async(dispatch_get_main_queue(),^{completion(response);});
    }
}
void VIMPresentError(NSError *error,NSWindow *window) {
    if(!error)return;
    VIMMachine *machine=error.userInfo[@"RetryMachine"];
    NSError *(^retryLiveEdit)(void)=error.userInfo[@"RetryLiveEdit"];
    if(!machine&&!retryLiveEdit){VIMPresentAlert([NSAlert alertWithError:error],window,nil);return;}

    // Retry the outstanding work only. Replaying the original action could
    // invert a preference again, add a second share or repeat a rename.
    NSAlert *alert=[NSAlert new];
    alert.messageText=error.localizedDescription;
    [alert addButtonWithTitle:VIMLocalized(@"library.try-again", @"Try Again")];
    [alert addButtonWithTitle:VIMLocalized(@"common.cancel", @"Cancel")];
    VIMPresentAlert(alert,window,^(NSModalResponse response){
        if(response!=NSAlertFirstButtonReturn)return;
        NSError *failure=nil;
        if(retryLiveEdit)failure=retryLiveEdit();
        else [machine retrySettingsError:error error:&failure];
        if(failure)VIMPresentError(failure,window);
    });
}
