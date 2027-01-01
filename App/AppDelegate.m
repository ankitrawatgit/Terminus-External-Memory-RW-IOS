#import "AppDelegate.h"
#import "../MemInspector/CMIVMWrapper.h"
#import "../MemInspector/CMIKeepAlive.h"
#import "../kexploit/kernel_session.h"

// Satisfies TaskRop/RemoteCall.m link reference without pulling in Cyanide's
// full Process Viewer module; external memory inspection does not use RemoteCall.
int procmgr_task_thread_count_offset(void) {
    return -1;
}

static void cmi_teardown_krw_safely(void) {
    [CMIKeepAlive setEnabled:NO];
    [CMIVMWrapper clearPageCache];
    if (kernel_session_ready() || kernel_session_active()) {
        kernel_session_shutdown();
    }
}

@implementation AppDelegate

- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {
    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(onTerminateNotification:)
                                                 name:UIApplicationWillTerminateNotification
                                               object:nil];
    return YES;
}

- (void)onTerminateNotification:(NSNotification *)note {
    cmi_teardown_krw_safely();
}

- (void)applicationDidEnterBackground:(UIApplication *)application {
    if (![CMIKeepAlive isRunning]) {
        cmi_teardown_krw_safely();
    }
}

- (void)applicationWillTerminate:(UIApplication *)application {
    cmi_teardown_krw_safely();
}

- (UISceneConfiguration *)application:(UIApplication *)application
configurationForConnectingSceneSession:(UISceneSession *)connectingSceneSession
                              options:(UISceneConnectionOptions *)options {
    UISceneConfiguration *config = [[UISceneConfiguration alloc] initWithName:@"Default Configuration"
                                                                   sessionRole:connectingSceneSession.role];
    config.delegateClass = NSClassFromString(@"SceneDelegate");
    return config;
}

@end
