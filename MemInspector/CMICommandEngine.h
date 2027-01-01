#import <Foundation/Foundation.h>
#import "CMITaskPort.h"

NS_ASSUME_NONNULL_BEGIN

@interface CMICommandEngine : NSObject

@property (nonatomic, readonly) BOOL isAttached;
@property (nonatomic, readonly) pid_t attachedPID;
@property (nonatomic, readonly) mach_port_t attachedTaskPort;

/// Executes a command string (`help`, `init`, `attach <pid|name>`, `detach`,
/// `images [<pid>]`, `regions [<pid>]`, `read <addr> <len> [<pid>]`,
/// `write <addr> <hexbytes> [<pid>]`, `findbase <name> [<pid>]`, `macho <addr> [<pid>]`, `status`).
- (NSString *)executeCommand:(NSString *)commandLine;

@end

NS_ASSUME_NONNULL_END
