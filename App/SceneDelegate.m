#import "SceneDelegate.h"
#import "../MemInspector/MemInspectorViewController.h"
#import "../MemInspector/CMIVMWrapper.h"
#import "../MemInspector/CMIKeepAlive.h"
#import "../kexploit/kernel_session.h"

@implementation SceneDelegate

- (void)scene:(UIScene *)scene
willConnectToSession:(UISceneSession *)session
      options:(UISceneConnectionOptions *)options {
    if (![scene isKindOfClass:[UIWindowScene class]]) return;
    UIWindowScene *windowScene = (UIWindowScene *)scene;

    self.window = [[UIWindow alloc] initWithWindowScene:windowScene];
    MemInspectorViewController *root = [[MemInspectorViewController alloc] init];
    UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:root];
    self.window.rootViewController = nav;
    [self.window makeKeyAndVisible];
}

- (void)sceneDidEnterBackground:(UIScene *)scene {
    // Keep KRW alive in background when CMIKeepAlive is running; otherwise
    // tear down before iOS suspends/kills the app.
    if (![CMIKeepAlive isRunning]) {
        [CMIVMWrapper clearPageCache];
        if (kernel_session_ready() || kernel_session_active()) {
            kernel_session_shutdown();
        }
    }
}

- (void)sceneDidDisconnect:(UIScene *)scene {
    [CMIKeepAlive setEnabled:NO];
    [CMIVMWrapper clearPageCache];
    if (kernel_session_ready() || kernel_session_active()) {
        kernel_session_shutdown();
    }
}

@end
