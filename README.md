# Terminus External Memory Read/Write IOS

An external, zero-injection iOS external process memory inspector and high-speed R/W base project built on top of **Terminus** kernel R/W primitives (`iOS 27.0 – 27.2.1`, `arm64e`).

Instead of injecting dylibs into target processes or forging `ipc_port.ip_kobject` (which triggers PAC/SPTM kernel panics on modern iOS), `TerminusExternalMemoryRWIOS` resolves the target's `proc` -> `task` -> `vm_map` via kernel R/W and maps remote `vm_object` pages directly into its own address space using a persistent `VMShmem` page cache.

You can also use this repo directly as a **starter project** for your own external iOS memory tools — the core `MemInspector/` module already exposes `CMITaskPortAcquireForPID` (attach), `CMIDylibEnumerator` (`findImageNamed:inTarget:error:` for module bases), and `CMIVMWrapper` (`readMemoryInTarget:address:size:error:` / `writeMemoryInTarget:address:data:error:`).

> **Need an external `SpringBoard` overlay too?**
> **[Terminus-SpringBoard-Overlay](https://github.com/ankitrawatgit/Terminus-SpringBoard-Overlay)**

[![Views](https://hits.sh/github.com/ankitrawatgit/Terminus-External-Memory-RW-IOS.svg?label=views&color=3A56D4)](https://github.com/ankitrawatgit/Terminus-External-Memory-RW-IOS)
---

## Key Features

- **Zero Injection:** Reads and writes target process memory externally — no `DYLD_INSERT_LIBRARIES`, no remote threads, no Mach exception port hijacking.
- **PAC/SPTM-Safe Attach (`CMITaskPort`):** Resolves `proc_find` -> `proc_task` -> `task_get_vm_map` without writing `ipc_port.ip_kobject`.
- **High-Speed Cached R/W (`CMIVMWrapper`):**
  - Caches up to 256 `vm_map_remote_page` (`VMShmem`) mappings in local shared memory.
  - Measured **~1.87M reads/sec** (`5.33 ms` for `10,000 x 64B` reads) against `SpringBoard` (PID 37).
- **External Mach-O & Region Enumeration (`CMIDylibEnumerator`):**
  - Walks `vm_map` entries (`vm_map_iterate_entries`) to list memory regions, protections (`rwx`), and backing `vm_object`s.
  - Scans executable `r-x` regions for `MH_MAGIC_64` headers and parses `LC_ID_DYLIB` / `LC_SEGMENT_64`.
- **Background KeepAlive (`CMIKeepAlive`):**
  - Uses a silent looping `AVAudioSessionCategoryPlayback` (`MixWithOthers`) session so KRW and cached `VMShmem` mappings stay alive in the background while you inspect a foreground app/game.
  - Automatically tears down KRW (`kernel_session_shutdown()`) on app termination (`applicationWillTerminate:` / `sceneDidDisconnect:`) or on backgrounding when KeepAlive is off.

---

## Supported Devices & iOS Versions

Kernel R/W and offset profiles are provided by the bundled **Terminus** / **Cyanide-terminus** backend, targeting **iOS 27.0 through 27.2.1** (`arm64e` iPhone & iPad models, including A13–A19 and M-series iPads with device-specific kernelcache/offset profiles).

- See `Cyanide-terminus/SUPPORT-MATRIX.md` upstream for the full per-device/build compatibility matrix:
  https://github.com/kolbicz/Cyanide-terminus/blob/main/SUPPORT-MATRIX.md
- Requires a device/build supported by Terminus's kernelcache/offset resolver (`offsets.m` & `terminus_backend.m`).

---


## Testing: Building & Packaging (.ipa)

```sh
git clone
cd TerminusExternalMemoryRWIOS

xcodebuild \
  -project TerminusExternalMemoryRWIOS.xcodeproj \
  -scheme TerminusExternalMemoryRWIOS \
  -configuration Release \
  -sdk iphoneos \
  -destination 'generic/platform=iOS' \
  CODE_SIGNING_ALLOWED=NO \
  -derivedDataPath /tmp/TEMRW_DD \
  build

mkdir -p build Payload
cp -R /tmp/TEMRW_DD/Build/Products/Release-iphoneos/TerminusExternalMemoryRWIOS.app Payload/
zip -qry build/TerminusExternalMemoryRWIOS.ipa Payload
rm -rf Payload
```

Sign and install `build/TerminusExternalMemoryRWIOS.ipa` on your research device using your preferred signing tool.

---

## Safety Note (KRW Socket Teardown)

Terminus's socket KRW carrier holds an app-backed receive-queue header in the kernel until `krw_deinit()` / `kernel_session_shutdown()` restores the kernel queue words. **Before uninstalling the app while KRW is active**, run `keepalive off` or swipe the app cleanly from the App Switcher so `applicationWillTerminate:` / `sceneDidDisconnect:` tears down KRW first.

---

## Credits & Licenses

- **Terminus** by Revealer-team (`https://github.com/Revealer-team/Terminus`) — **GPL-3.0** (see `terminus/LICENSE-Terminus-GPL-3.0.txt` and `terminus/NOTICE-Terminus.txt`).
- **Cyanide-terminus** (`https://github.com/kolbicz/Cyanide-terminus`) — **AGPL-3.0** / **GPL-3.0**.
- **TerminusExternalMemoryRWIOS** builds on these open-source components for authorized security research on user-owned devices.
