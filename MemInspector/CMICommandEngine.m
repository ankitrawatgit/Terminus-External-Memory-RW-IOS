#import "CMICommandEngine.h"
#import "CMIVMWrapper.h"
#import "CMIDylibEnumerator.h"
#import "CMIKeepAlive.h"
#import "../kexploit/kernel_session.h"
#import <unistd.h>

@interface CMICommandEngine () {
    CMITaskPortHandle _currentHandle;
    BOOL _hasHandle;
}
@end

@implementation CMICommandEngine

- (void)dealloc {
    if (_hasHandle) {
        CMITaskPortRelease(&_currentHandle);
        _hasHandle = NO;
    }
}

- (BOOL)isAttached {
    return _hasHandle && (_currentHandle.vmMapAddr != 0 || _currentHandle.taskPort != MACH_PORT_NULL);
}

- (pid_t)attachedPID {
    return _hasHandle ? _currentHandle.pid : -1;
}

- (mach_port_t)attachedTaskPort {
    return _hasHandle ? _currentHandle.taskPort : MACH_PORT_NULL;
}

- (BOOL)parseUInt64:(NSString *)token outValue:(uint64_t *)outVal {
    if (token.length == 0) return NO;
    NSScanner *scanner = [NSScanner scannerWithString:token];
    if ([token.lowercaseString hasPrefix:@"0x"]) {
        return [scanner scanHexLongLong:outVal] && scanner.isAtEnd;
    }
    unsigned long long val = 0;
    if ([scanner scanUnsignedLongLong:&val] && scanner.isAtEnd) {
        *outVal = val;
        return YES;
    }
    return NO;
}

- (BOOL)resolveTargetHandleForOptionalPIDToken:(nullable NSString *)pidToken
                                     outHandle:(CMITaskPortHandle *)outHandle
                                    ownsHandle:(BOOL *)ownsHandle
                                         error:(NSError **)error {
    *ownsHandle = NO;
    if (pidToken.length > 0) {
        pid_t pid = [self parsePIDFromToken:pidToken];
        if (pid <= 0) {
            if (error) {
                *error = [NSError errorWithDomain:@"com.cyanide.meminspector.cmd"
                                             code:-1
                                         userInfo:@{NSLocalizedDescriptionKey: [NSString stringWithFormat:@"Could not resolve PID for '%@'", pidToken]}];
            }
            return NO;
        }
        if (_hasHandle && _currentHandle.pid == pid) {
            *outHandle = _currentHandle;
            return YES;
        }
        if (!CMITaskPortAcquireForPID(pid, outHandle, error)) {
            return NO;
        }
        *ownsHandle = YES;
        return YES;
    }

    if (!_hasHandle || (_currentHandle.vmMapAddr == 0 && _currentHandle.taskPort == MACH_PORT_NULL)) {
        if (error) {
            *error = [NSError errorWithDomain:@"com.cyanide.meminspector.cmd"
                                         code:-2
                                     userInfo:@{NSLocalizedDescriptionKey: @"No target attached. Run: attach <pid|name> or pass <pid>."}];
        }
        return NO;
    }
    *outHandle = _currentHandle;
    return YES;
}

- (pid_t)parsePIDFromToken:(NSString *)token {
    if (token.length == 0) return -1;
    NSCharacterSet *digits = [NSCharacterSet decimalDigitCharacterSet];
    if ([[token stringByTrimmingCharactersInSet:digits] length] == 0) {
        return (pid_t)[token intValue];
    }
    return CMITaskPortFindPIDByName(token);
}

- (NSString *)helpText {
    return @"Commands:\n"
           @"  init | krw                   Initialize Cyanide kernel R/W session\n"
           @"  attach <pid|name>            Attach to target process vm_map\n"
           @"  detach                       Detach from current target\n"
           @"  status                       Show KRW & attached target status\n"
           @"  images [<pid>]               List loaded Mach-O images & bases\n"
           @"  findbase <substr> [<pid>]    Find image base matching name\n"
           @"  macho <addr> [<pid>]         Parse Mach-O segments at address\n"
           @"  regions [<pid>]              List VM regions\n"
           @"  read <addr> <len> [<pid>]    Hexdump target memory\n"
           @"  write <addr> <hex> [<pid>]   Write hex bytes to target memory\n"
           @"  bench <addr> <count> [<pid>] Benchmark cached 64B reads/sec\n"
           @"  flushcache                   Release cached remote page mappings\n"
           @"  keepalive [on|off]           Background audio keepalive for KRW\n";
}

- (NSString *)executeCommand:(NSString *)commandLine {
    NSString *trimmed = [commandLine stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (trimmed.length == 0) return @"";

    NSArray<NSString *> *rawParts = [trimmed componentsSeparatedByCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
    NSMutableArray<NSString *> *args = [NSMutableArray array];
    for (NSString *p in rawParts) {
        if (p.length > 0) [args addObject:p];
    }
    if (args.count == 0) return @"";

    NSString *cmd = args[0].lowercaseString;

    if ([cmd isEqualToString:@"help"] || [cmd isEqualToString:@"?"]) {
        return [self helpText];
    }

    if ([cmd isEqualToString:@"init"] || [cmd isEqualToString:@"krw"]) {
        NSError *err = nil;
        if (!CMITaskPortEnsureKRW(&err)) {
            return [NSString stringWithFormat:@"[!] KRW init failed: %@", err.localizedDescription];
        }
        BOOL ka = [CMIKeepAlive setEnabled:YES];
        return [NSString stringWithFormat:@"[+] KRW ready (kernel_base=0x%llx slide=0x%llx, keepalive=%@)",
                g_kernel_base, g_kernel_slide, ka ? @"ON" : @"OFF"];
    }

    if ([cmd isEqualToString:@"keepalive"]) {
        if (args.count >= 2) {
            NSString *arg = args[1].lowercaseString;
            if ([arg isEqualToString:@"on"] || [arg isEqualToString:@"1"] || [arg isEqualToString:@"true"]) {
                BOOL ok = [CMIKeepAlive setEnabled:YES];
                return [NSString stringWithFormat:@"[+] KeepAlive: %@", ok ? @"ON" : @"FAILED"];
            }
            if ([arg isEqualToString:@"off"] || [arg isEqualToString:@"0"] || [arg isEqualToString:@"false"]) {
                [CMIKeepAlive setEnabled:NO];
                return @"[+] KeepAlive: OFF";
            }
            return @"[!] Usage: keepalive [on|off]";
        }
        return [NSString stringWithFormat:@"[*] KeepAlive: %@", [CMIKeepAlive isRunning] ? @"ON" : @"OFF"];
    }

    if ([cmd isEqualToString:@"status"]) {
        BOOL krw = kernel_session_ready() && kernel_session_active();
        NSString *ka = [CMIKeepAlive isRunning] ? @"ON" : @"OFF";
        if (_hasHandle) {
            return [NSString stringWithFormat:@"KRW: %@ (base=0x%llx) | KeepAlive: %@\nTarget: PID %d | proc=0x%llx task=0x%llx vm_map=0x%llx",
                    krw ? @"READY" : @"INACTIVE", g_kernel_base, ka,
                    _currentHandle.pid, _currentHandle.procAddr, _currentHandle.taskAddr, _currentHandle.vmMapAddr];
        }
        return [NSString stringWithFormat:@"KRW: %@ (base=0x%llx) | KeepAlive: %@\nTarget: <none> (self pid=%d)",
                krw ? @"READY" : @"INACTIVE", g_kernel_base, ka, getpid()];
    }

    if ([cmd isEqualToString:@"detach"]) {
        if (!_hasHandle) return @"[*] Not attached.";
        pid_t oldPid = _currentHandle.pid;
        CMITaskPortRelease(&_currentHandle);
        _hasHandle = NO;
        return [NSString stringWithFormat:@"[+] Detached from PID %d", oldPid];
    }

    if ([cmd isEqualToString:@"attach"]) {
        if (args.count < 2) return @"[!] Usage: attach <pid|name>";
        pid_t pid = [self parsePIDFromToken:args[1]];
        if (pid <= 0) {
            return [NSString stringWithFormat:@"[!] Process '%@' not found", args[1]];
        }
        CMITaskPortHandle nextHandle;
        NSError *err = nil;
        if (!CMITaskPortAcquireForPID(pid, &nextHandle, &err)) {
            return [NSString stringWithFormat:@"[!] attach(%d) failed: %@", pid, err.localizedDescription];
        }
        if (_hasHandle) {
            CMITaskPortRelease(&_currentHandle);
        }
        _currentHandle = nextHandle;
        _hasHandle = YES;
        return [NSString stringWithFormat:@"[+] Attached to PID %d (proc=0x%llx, task=0x%llx, vm_map=0x%llx)",
                _currentHandle.pid, _currentHandle.procAddr, _currentHandle.taskAddr, _currentHandle.vmMapAddr];
    }

    if ([cmd isEqualToString:@"images"]) {
        NSString *pidTok = args.count >= 2 ? args[1] : nil;
        CMITaskPortHandle target;
        BOOL owns = NO;
        NSError *err = nil;
        if (![self resolveTargetHandleForOptionalPIDToken:pidTok outHandle:&target ownsHandle:&owns error:&err]) {
            return [NSString stringWithFormat:@"[!] %@", err.localizedDescription];
        }
        NSArray<CMIImageInfo *> *images = [CMIDylibEnumerator loadedImagesInTarget:&target error:&err];
        if (owns) CMITaskPortRelease(&target);
        if (!images) {
            return [NSString stringWithFormat:@"[!] images(%d) failed: %@", target.pid, err.localizedDescription];
        }
        NSMutableString *out = [NSMutableString stringWithFormat:@"[+] PID %d: %lu loaded images\n", target.pid, (unsigned long)images.count];
        for (NSUInteger i = 0; i < images.count; i++) {
            CMIImageInfo *img = images[i];
            [out appendFormat:@"[%3lu] 0x%012llx (size=0x%08llx) %@\n",
             (unsigned long)i, img.loadAddress, img.textSize, img.path];
        }
        return out;
    }

    if ([cmd isEqualToString:@"findbase"]) {
        if (args.count < 2) return @"[!] Usage: findbase <name_substr> [<pid>]";
        NSString *query = args[1];
        NSString *pidTok = args.count >= 3 ? args[2] : nil;
        CMITaskPortHandle target;
        BOOL owns = NO;
        NSError *err = nil;
        if (![self resolveTargetHandleForOptionalPIDToken:pidTok outHandle:&target ownsHandle:&owns error:&err]) {
            return [NSString stringWithFormat:@"[!] %@", err.localizedDescription];
        }
        CMIImageInfo *img = [CMIDylibEnumerator findImageNamed:query inTarget:&target error:&err];
        if (owns) CMITaskPortRelease(&target);
        if (!img) {
            return err ? [NSString stringWithFormat:@"[!] findbase failed: %@", err.localizedDescription]
                       : [NSString stringWithFormat:@"[-] No image matching '%@' in PID %d", query, target.pid];
        }
        return [NSString stringWithFormat:@"[+] %@ -> base=0x%llx textSize=0x%llx (%@)",
                img.name, img.loadAddress, img.textSize, img.path];
    }

    if ([cmd isEqualToString:@"macho"]) {
        if (args.count < 2) return @"[!] Usage: macho <addr> [<pid>]";
        uint64_t addr = 0;
        if (![self parseUInt64:args[1] outValue:&addr]) {
            return [NSString stringWithFormat:@"[!] Invalid address '%@'", args[1]];
        }
        NSString *pidTok = args.count >= 3 ? args[2] : nil;
        CMITaskPortHandle target;
        BOOL owns = NO;
        NSError *err = nil;
        if (![self resolveTargetHandleForOptionalPIDToken:pidTok outHandle:&target ownsHandle:&owns error:&err]) {
            return [NSString stringWithFormat:@"[!] %@", err.localizedDescription];
        }
        NSString *desc = [CMIDylibEnumerator describeMachOAtAddress:addr inTarget:&target error:&err];
        if (owns) CMITaskPortRelease(&target);
        return desc ?: [NSString stringWithFormat:@"[!] macho failed: %@", err.localizedDescription];
    }

    if ([cmd isEqualToString:@"regions"]) {
        NSString *pidTok = args.count >= 2 ? args[1] : nil;
        CMITaskPortHandle target;
        BOOL owns = NO;
        NSError *err = nil;
        if (![self resolveTargetHandleForOptionalPIDToken:pidTok outHandle:&target ownsHandle:&owns error:&err]) {
            return [NSString stringWithFormat:@"[!] %@", err.localizedDescription];
        }
        NSArray<CMIVMRegionInfo *> *regions = [CMIVMWrapper regionsInTarget:&target limit:256 error:&err];
        if (owns) CMITaskPortRelease(&target);
        if (!regions) {
            return [NSString stringWithFormat:@"[!] regions(%d) failed: %@", target.pid, err.localizedDescription];
        }
        NSMutableString *out = [NSMutableString stringWithFormat:@"[+] PID %d: %lu regions (capped at 256)\n", target.pid, (unsigned long)regions.count];
        for (CMIVMRegionInfo *r in regions) {
            [out appendFormat:@"0x%012llx - 0x%012llx  (%10llu)  %@  %@\n",
             r.startAddress, r.endAddress, r.size, r.protectionString,
             r.isSubmap ? @"submap" : [NSString stringWithFormat:@"obj=0x%llx", r.vmObject]];
        }
        return out;
    }

    if ([cmd isEqualToString:@"read"]) {
        if (args.count < 3) return @"[!] Usage: read <addr> <len> [<pid>]";
        uint64_t addr = 0;
        uint64_t len = 0;
        if (![self parseUInt64:args[1] outValue:&addr] || ![self parseUInt64:args[2] outValue:&len]) {
            return @"[!] Invalid address or length";
        }
        if (len == 0 || len > 0x10000) {
            return @"[!] Length must be between 1 and 65536 bytes";
        }
        NSString *pidTok = args.count >= 4 ? args[3] : nil;
        CMITaskPortHandle target;
        BOOL owns = NO;
        NSError *err = nil;
        if (![self resolveTargetHandleForOptionalPIDToken:pidTok outHandle:&target ownsHandle:&owns error:&err]) {
            return [NSString stringWithFormat:@"[!] %@", err.localizedDescription];
        }
        NSData *data = [CMIVMWrapper readMemoryInTarget:&target address:addr size:len error:&err];
        if (owns) CMITaskPortRelease(&target);
        if (!data) {
            return [NSString stringWithFormat:@"[!] read failed: %@", err.localizedDescription];
        }
        return [CMIVMWrapper hexDumpData:data baseAddress:addr];
    }

    if ([cmd isEqualToString:@"write"]) {
        if (args.count < 3) return @"[!] Usage: write <addr> <hexbytes> [<pid>]";
        uint64_t addr = 0;
        if (![self parseUInt64:args[1] outValue:&addr]) {
            return [NSString stringWithFormat:@"[!] Invalid address '%@'", args[1]];
        }
        NSString *pidTok = nil;
        NSUInteger hexEnd = args.count;
        if (args.count >= 4) {
            pid_t maybePid = [self parsePIDFromToken:args.lastObject];
            if (maybePid > 0 && args.lastObject.length <= 6) {
                pidTok = args.lastObject;
                hexEnd = args.count - 1;
            }
        }
        NSString *hexStr = [[args subarrayWithRange:NSMakeRange(2, hexEnd - 2)] componentsJoinedByString:@""];
        NSError *err = nil;
        NSData *bytes = [CMIVMWrapper dataFromHexString:hexStr error:&err];
        if (!bytes) {
            return [NSString stringWithFormat:@"[!] %@", err.localizedDescription];
        }

        CMITaskPortHandle target;
        BOOL owns = NO;
        if (![self resolveTargetHandleForOptionalPIDToken:pidTok outHandle:&target ownsHandle:&owns error:&err]) {
            return [NSString stringWithFormat:@"[!] %@", err.localizedDescription];
        }
        BOOL ok = [CMIVMWrapper writeMemoryInTarget:&target address:addr data:bytes error:&err];
        if (owns) CMITaskPortRelease(&target);
        if (!ok) {
            return [NSString stringWithFormat:@"[!] write failed: %@", err.localizedDescription];
        }
        return [NSString stringWithFormat:@"[+] Wrote %lu bytes to 0x%llx (PID %d)",
                (unsigned long)bytes.length, addr, target.pid];
    }

    if ([cmd isEqualToString:@"flushcache"]) {
        [CMIVMWrapper clearPageCache];
        return @"[+] Cleared remote page cache";
    }

    if ([cmd isEqualToString:@"bench"]) {
        if (args.count < 3) return @"[!] Usage: bench <addr> <count> [<pid>]";
        uint64_t addr = 0;
        uint64_t count = 0;
        if (![self parseUInt64:args[1] outValue:&addr] || ![self parseUInt64:args[2] outValue:&count]) {
            return @"[!] Invalid address or count";
        }
        if (count == 0 || count > 1000000) {
            return @"[!] Count must be between 1 and 1,000,000";
        }
        NSString *pidTok = args.count >= 4 ? args[3] : nil;
        CMITaskPortHandle target;
        BOOL owns = NO;
        NSError *err = nil;
        if (![self resolveTargetHandleForOptionalPIDToken:pidTok outHandle:&target ownsHandle:&owns error:&err]) {
            return [NSString stringWithFormat:@"[!] %@", err.localizedDescription];
        }

        // First read warms the page cache; measure both cold + cached throughput.
        uint64_t t0 = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
        NSData *warm = [CMIVMWrapper readMemoryInTarget:&target address:addr size:64 error:&err];
        uint64_t tWarm = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
        if (!warm) {
            if (owns) CMITaskPortRelease(&target);
            return [NSString stringWithFormat:@"[!] bench failed on initial read: %@", err.localizedDescription];
        }

        uint64_t tLoopStart = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
        for (uint64_t i = 0; i < count; i++) {
            @autoreleasepool {
                NSData *d = [CMIVMWrapper readMemoryInTarget:&target address:addr size:64 error:&err];
                if (!d) {
                    if (owns) CMITaskPortRelease(&target);
                    return [NSString stringWithFormat:@"[!] bench failed at iter %llu: %@", i, err.localizedDescription];
                }
            }
        }
        uint64_t tLoopEnd = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
        if (owns) CMITaskPortRelease(&target);

        double coldMs = (double)(tWarm - t0) / 1e6;
        double loopMs = (double)(tLoopEnd - tLoopStart) / 1e6;
        double rps = loopMs > 0 ? ((double)count / (loopMs / 1000.0)) : 0.0;
        return [NSString stringWithFormat:@"[+] bench %llu x 64B @ 0x%llx (PID %d):\n"
                                          @"    cold map+read : %.2f ms\n"
                                          @"    cached loop   : %.2f ms (%.0f reads/sec)",
                count, addr, target.pid, coldMs, loopMs, rps];
    }

    return [NSString stringWithFormat:@"[!] Unknown command '%@'. Type 'help'.", cmd];
}

@end
