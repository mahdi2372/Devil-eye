# Devil's Eye — Detection Catalogue

Every detection in Devil's Eye is documented in the mandatory format:

> **What was detected → Where it was detected → Which evidence supports it →
> Confidence → Risk contribution**

Rules fire into *indicators*; indicators never equal verdicts. Verdicts are
produced by the scoring engine from the aggregate, allowlist-dampened,
coverage-scaled picture.


## Category: `ancestry`

### DE-ANC-001 — Protected process launched by a scripting/shell host

| Aspect | Detail |
|---|---|
| **What** | The protected game/emulator was started by cmd/powershell/wscript/mshta instead of its normal launcher. |
| **Where** | Process tree (parent→child relation). |
| **Evidence** | Process evidence for both parent and child. |
| **Base confidence** | 0.65 |
| **Severity** | 6.0 / 10 |
| **Risk contribution** | Medium-high for games/emulators; cheat loaders frequently boot games through a shell. |

## Category: `command_line`

### DE-CMD-001 — Suspicious command-line pattern

| Aspect | Detail |
|---|---|
| **What** | Command line matches known injection/obfuscation/tampering/living-off-the-land patterns. |
| **Where** | Process command line (process inventory / Sysmon EID1 / Security 4688). |
| **Evidence** | Process evidence carrying the raw command line. |
| **Base confidence** | 0.7 |
| **Severity** | 5.0 / 10 |
| **Risk contribution** | Varies by pattern; encoded PowerShell alone is low, explicit --inject or Defender tampering is high. |

### DE-FF-002 — Suspicious ADB or emulator-bridge tampering

| Aspect | Detail |
|---|---|
| **What** | ADB executed from a non-emulator/staging folder, ran mod-push commands, or an unsigned tool holds a local ADB socket. |
| **Where** | Process inventory + command lines + TCP connections (ports 5037/5555-5585). |
| **Evidence** | Process/command-line/network evidence. |
| **Base confidence** | 0.75 |
| **Severity** | 7.0 / 10 |
| **Risk contribution** | High: Free Fire emulator panels often push modified libil2cpp.so or connect directly over local ADB ports. |

## Category: `driver`

### DE-DRV-001 — Driver with invalid or missing signature

| Aspect | Detail |
|---|---|
| **What** | A kernel driver is unsigned or fails integrity checks. |
| **Where** | Driver inventory + CodeIntegrity operational events. |
| **Evidence** | Driver evidence + CodeIntegrity 3033/3034 events when present. |
| **Base confidence** | 0.9 |
| **Severity** | 10.0 / 10 |
| **Risk contribution** | Critical: ring-0 code can read/write any game memory. |

### DE-KRN-001 — Boot configuration integrity weakened (TESTSIGNING / NOINTEGRITYCHECKS)

| Aspect | Detail |
|---|---|
| **What** | BCD boot options or SystemStartOptions enable TESTSIGNING, NOINTEGRITYCHECKS, DEBUG, or disable NX. |
| **Where** | bcdedit /enum {current} and HKLM\SYSTEM\CurrentControlSet\Control\SystemStartOptions. |
| **Evidence** | Boot configuration telemetry evidence. |
| **Base confidence** | 0.9 |
| **Severity** | 8.5 / 10 |
| **Risk contribution** | Very high: unsigned kernel cheat drivers and rootkits rely on TESTSIGNING or disabled integrity checks. |

### DE-KRN-002 — UEFI Secure Boot disabled or Legacy BIOS firmware

| Aspect | Detail |
|---|---|
| **What** | UEFI Secure Boot is disabled or system booted in Legacy BIOS without UEFI Secure Boot verification. |
| **Where** | Confirm-SecureBootUEFI / SecureBoot\State / FirmwareType. |
| **Evidence** | UEFI Secure Boot telemetry evidence. |
| **Base confidence** | 0.85 |
| **Severity** | 2.5 / 10 |
| **Risk contribution** | Low posture signal alone (common on custom PCs), but lowers boot-chain assurance when combined with unsigned drivers. |

### DE-KRN-003 — HVCI (Memory Integrity) or Vulnerable Driver Blocklist disabled

| Aspect | Detail |
|---|---|
| **What** | Hypervisor-Protected Code Integrity (HVCI) or Microsoft Vulnerable Driver Blocklist is disabled. |
| **Where** | Win32_DeviceGuard / HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard & CI\Config. |
| **Evidence** | Code Integrity / DeviceGuard telemetry evidence. |
| **Base confidence** | 0.8 |
| **Severity** | 2.5 / 10 |
| **Risk contribution** | Low posture signal alone (gaming PCs/emulators sometimes turn HVCI off), but enables BYOVD attacks. |

### DE-KRN-004 — BYOVD vulnerable kernel driver or memory-mapping driver detected

| Aspect | Detail |
|---|---|
| **What** | A documented BYOVD vulnerable driver (e.g. iqvw64e/RTCore64/WinRing0/dbutil) or non-Microsoft .sys importing MmMapIoSpace/MmCopyVirtualMemory is present. |
| **Where** | Driver inventory + static .sys PE imports + BYOVD catalog. |
| **Evidence** | Driver evidence + static PE/SHA-256 inspection. |
| **Base confidence** | 0.92 |
| **Severity** | 9.5 / 10 |
| **Risk contribution** | Critical: BYOVD drivers grant arbitrary Ring-0 physical/virtual memory read-write to bypass anti-cheat. |

### DE-KRN-005 — Cross-view kernel rootkit or hidden module/process anomaly

| Aspect | Detail |
|---|---|
| **What** | Kernel module or running process differs between OS views (EnumDeviceDrivers/Registry vs Win32_SystemDriver, Toolhelp32 vs Win32_Process, or loaded driver missing on disk). |
| **Where** | Cross-view kernel module & process comparison. |
| **Evidence** | CrossView EnumDeviceDrivers / RegistryServices / Toolhelp32 evidence. |
| **Base confidence** | 0.9 |
| **Severity** | 9.5 / 10 |
| **Risk contribution** | Critical: discrepancy between kernel/registry/WMI/disk views is the hallmark of rootkits and manually mapped drivers. |

### DE-MAC-002 — Mouse/keyboard input filter driver (Interception / macro driver) detected

| Aspect | Detail |
|---|---|
| **What** | A non-standard mouse/keyboard Class filter driver (such as Interception, reWASD, vmulti, or rawaccel) is loaded or registered. |
| **Where** | Control\Class Mouse/Keyboard UpperFilters/LowerFilters + kernel driver inventory. |
| **Evidence** | Registry class filter entry or loaded kernel driver. |
| **Base confidence** | 0.85 |
| **Severity** | 7.5 / 10 |
| **Risk contribution** | High: Interception and virtual HID drivers inject synthetic mouse recoil/drag-headshot input bypassing OS/emulator checks. |

## Category: `file_integrity`

### DE-AUTH-001 — KeyAuth or cheat licensing/auth SDK detected

| Aspect | Detail |
|---|---|
| **What** | An EXE, DLL, or DNS lookup references KeyAuth (keyauth.win/.cc/.uk), Auth.gg, or similar panel authentication SDKs. |
| **Where** | Static PE/UTF-16 string inspection, loaded/staged DLLs, and DNS client cache / Sysmon EID 22. |
| **Evidence** | PE inspection evidence, DLL inventory, or DNS telemetry. |
| **Base confidence** | 0.9 |
| **Severity** | 8.0 / 10 |
| **Risk contribution** | High: Free Fire panels and paid cheat loaders rely heavily on KeyAuth / Auth.gg license verification. |

### DE-FILE-001 — Prefetch proves execution of a staged binary

| Aspect | Detail |
|---|---|
| **What** | Prefetch contains an entry for a binary that is also staged in a temp dir — executed, not just dropped. |
| **Where** | C:\Windows\Prefetch. |
| **Evidence** | Prefetch artifact evidence + matching process/persistence path. |
| **Base confidence** | 0.8 |
| **Severity** | 4.0 / 10 |
| **Risk contribution** | Low alone, but upgrades drop-only findings to 'executed'. |

### DE-FILE-002 — Forensic trace of deleted or suspicious 3rd-party tool

| Aspect | Detail |
|---|---|
| **What** | Prefetch, BAM, ShimCache, MUICache, UserAssist, Recycle Bin, or Browser Downloads shows execution/deletion of a staging/user binary or cheat/panel/KeyAuth tool. |
| **Where** | Prefetch / BAM / ShimCache / MUICache / UserAssist / Recycle Bin / Browser Downloads / Explorer MRU. |
| **Evidence** | Forensic artifact record (path, timestamp, on-disk presence). |
| **Base confidence** | 0.8 |
| **Severity** | 6.5 / 10 |
| **Risk contribution** | High: catches Free Fire panel EXEs/DLLs executed, downloaded, or deleted before inspection. |

### DE-FILE-003 — NTFS $MFT timestomping detected ($SI vs $FILE_NAME mismatch)

| Aspect | Detail |
|---|---|
| **What** | A binary's NTFS $STANDARD_INFORMATION creation timestamp is significantly older than its kernel-maintained $FILE_NAME attribute. |
| **Where** | NTFS Master File Table record (FSCTL_GET_NTFS_FILE_RECORD). |
| **Evidence** | MFT $SI vs $FN FILETIME comparison from DevilsEyeNative.dll. |
| **Base confidence** | 0.9 |
| **Severity** | 8.5 / 10 |
| **Risk contribution** | High: deliberately backdating file timestamps is an anti-forensic technique used to hide recent cheat drops. |

### DE-FILE-004 — Suspicious NTFS Alternate Data Stream or cheat-host Zone.Identifier

| Aspect | Detail |
|---|---|
| **What** | A user binary carries a non-standard hidden NTFS Alternate Data Stream or a Zone.Identifier proving download from Discord/Mega/MediaFire/Telegram or a cheat domain. |
| **Where** | NTFS Alternate Data Streams (:Zone.Identifier / FindFirstStreamW). |
| **Evidence** | Stream list or HostUrl/ReferrerUrl metadata. |
| **Base confidence** | 0.82 |
| **Severity** | 6.5 / 10 |
| **Risk contribution** | Medium-high: proves external cheat-hosting download source or hidden NTFS stream payload. |

### DE-HWID-001 — HWID spoofer tool or spoofed hardware serial anomaly

| Aspect | Detail |
|---|---|
| **What** | Execution/presence of an HWID/MAC/VolumeID spoofer or manual driver mapper, or spoofed disk serial strings. |
| **Where** | Execution artifacts, processes, drivers, and Win32_DiskDrive. |
| **Evidence** | Artifact / process / hardware telemetry. |
| **Base confidence** | 0.85 |
| **Severity** | 8.0 / 10 |
| **Risk contribution** | High: HWID spoofers and kdmapper are standard companions to paid cheat panels and ban evasion. |

### DE-PE-001 — Packed, high-entropy, or PyInstaller-bundled unsigned binary

| Aspect | Detail |
|---|---|
| **What** | An unsigned EXE/DLL exhibits packer/protector sections (UPX/VMProtect/Themida/Enigma), PyInstaller bundling, or high section entropy (>=7.2). |
| **Where** | Static PE header and section analysis. |
| **Evidence** | Signature / staged binary PE inspection evidence. |
| **Base confidence** | 0.75 |
| **Severity** | 6.0 / 10 |
| **Risk contribution** | Medium-high: Free Fire panel EXEs are routinely packed with UPX, VMProtect, ConfuserEx, or PyInstaller. |

### DE-PE-002 — PE imports injection/memory APIs, cheat keywords, or masquerades

| Aspect | Detail |
|---|---|
| **What** | An unsigned EXE/DLL imports process-injection/memory-manipulation APIs, contains Free Fire panel/cheat indicators, or masquerades OriginalFilename. |
| **Where** | Static PE import table, VersionInfo, and string metadata. |
| **Evidence** | Signature / staged binary PE inspection evidence. |
| **Base confidence** | 0.8 |
| **Severity** | 7.5 / 10 |
| **Risk contribution** | High: direct static fingerprint of external memory panels, DLL injectors, or disguised loaders. |

### DE-SIG-002 — Custom YARA-lite byte/AOB or string signature match

| Aspect | Detail |
|---|---|
| **What** | A binary matched a custom byte/AOB or string signature rule from config/custom_signatures.json. |
| **Where** | Static PE / binary byte scanner. |
| **Evidence** | Signature / staged binary PE inspection evidence. |
| **Base confidence** | 0.88 |
| **Severity** | 8.0 / 10 |
| **Risk contribution** | High: direct signature match for known Free Fire panels, KeyAuth loaders, or manual driver mappers. |

### DE-USN-001 — NTFS USN Journal shows deleted or suspicious executable activity

| Aspect | Detail |
|---|---|
| **What** | NTFS USN Journal records recent creation, rename, or Shift+Delete removal of a suspicious panel/cheat/driver file. |
| **Where** | NTFS Volume Change Journal (FSCTL_READ_USN_JOURNAL). |
| **Evidence** | USN Journal record (filename, reason flags, timestamp). |
| **Base confidence** | 0.8 |
| **Severity** | 7.0 / 10 |
| **Risk contribution** | High: detects files deleted via Shift+Delete even after Prefetch/Recycle Bin avoidance. |

## Category: `memory_integrity`

### DE-MEM-001 — Executable private memory in the protected process

| Aspect | Detail |
|---|---|
| **What** | MEM_PRIVATE region with execute protection — classic shellcode/injected-code shape. |
| **Where** | Virtual memory region metadata of the protected process. |
| **Evidence** | Memory region evidence (base/size/state/protect). |
| **Base confidence** | 0.75 |
| **Severity** | 8.0 / 10 |
| **Risk contribution** | High for a protected game/emulator (JIT engines normally use image-backed or RW→RX transitions). |

### DE-MEM-002 — Thread start address outside any module

| Aspect | Detail |
|---|---|
| **What** | A thread begins executing at an address not backed by a mapped image — injected thread. |
| **Where** | Thread metadata of the protected process. |
| **Evidence** | Thread evidence (tid/start_address/backing module). |
| **Base confidence** | 0.85 |
| **Severity** | 9.0 / 10 |
| **Risk contribution** | Very high: legitimate threads start inside ntdll/CLR/loader stubs. |

### DE-MEM-003 — Live external process holds VM_READ/VM_WRITE handle on protected target

| Aspect | Detail |
|---|---|
| **What** | Native handle table audit found an external unsigned/3rd-party process holding an open memory-access handle to a protected game or emulator. |
| **Where** | SystemExtendedHandleInformation (live kernel handle table, no Sysmon required). |
| **Evidence** | Native handle telemetry + source process evidence. |
| **Base confidence** | 0.88 |
| **Severity** | 8.5 / 10 |
| **Risk contribution** | Very high: external aimbot/ESP Free Fire panels open PROCESS_VM_READ/WRITE handles directly into HD-Player.exe. |

### DE-MEM-004 — Process RAM contains cheat, panel, or KeyAuth string trace

| Aspect | Detail |
|---|---|
| **What** | Read-only virtual memory scan across Windows service hosts (PcaSvc/DPS/Dnscache), explorer.exe, or emulator RAM matched known cheat/panel/KeyAuth strings. |
| **Where** | Process committed virtual memory (ReadProcessMemory via DevilsEyeNative.dll). |
| **Evidence** | Process RAM match (PID, service tag, matched pattern, surrounding snippet). |
| **Base confidence** | 0.88 |
| **Severity** | 8.5 / 10 |
| **Risk contribution** | Critical: proves execution or auth contact even after the cheat binary was Shift+Deleted from disk. |

### DE-MEM-005 — In-memory .text inline hook or reflective manual-mapped PE detected

| Aspect | Detail |
|---|---|
| **What** | An exported API prologue in memory (ntdll/kernel32/user32/ws2_32) is patched with a detour jump compared to disk, or an executable private region starts with an unbacked MZ/PE header. |
| **Where** | Protected game/emulator virtual memory & mapped DLL exports. |
| **Evidence** | Native disk-vs-RAM export prologue diff or unbacked MZ/PE region metadata. |
| **Base confidence** | 0.92 |
| **Severity** | 9.0 / 10 |
| **Risk contribution** | Critical: direct indicator of active API hooking or manual-mapped DLL injection. |

## Category: `module_integrity`

### DE-MOD-001 — Unsigned module loaded into the protected process

| Aspect | Detail |
|---|---|
| **What** | A DLL without a valid signature is mapped into the protected game/emulator. |
| **Where** | Module inventory of the protected process. |
| **Evidence** | Module evidence (path/base/size) + signature evidence. |
| **Base confidence** | 0.85 |
| **Severity** | 8.0 / 10 |
| **Risk contribution** | High: injected cheat DLLs are typically unsigned or stolen-signed. |

### DE-MOD-002 — System module masquerading (wrong path)

| Aspect | Detail |
|---|---|
| **What** | A module carries the name of a core Windows DLL but is loaded from outside System32/SysWOW64. |
| **Where** | Module inventory; path vs. canonical system directories. |
| **Evidence** | Module evidence with path + name; catalog of canonical locations. |
| **Base confidence** | 0.9 |
| **Severity** | 9.0 / 10 |
| **Risk contribution** | Very high: ntdll/kernel32 can only legitimately come from system directories. |

### DE-MOD-003 — Module loaded from temp/public directory

| Aspect | Detail |
|---|---|
| **What** | A DLL is mapped from a staging directory into any process. |
| **Where** | Module inventory. |
| **Evidence** | Module evidence (path). |
| **Base confidence** | 0.7 |
| **Severity** | 5.0 / 10 |
| **Risk contribution** | Medium: updaters do this occasionally; corroborate before escalation. |

### DE-MOD-004 — Unsigned 3rd-party or proxy-sideloaded DLL detected

| Aspect | Detail |
|---|---|
| **What** | An unsigned 3rd-party DLL or known proxy-sideload DLL (version.dll/d3d11.dll/xinput1_3.dll/imgui.dll) was loaded from a non-OS folder or staged on disk. |
| **Where** | Loaded process modules + staging directory sweep. |
| **Evidence** | Module evidence or staged DLL artifact + Authenticode signature. |
| **Base confidence** | 0.75 |
| **Severity** | 6.5 / 10 |
| **Risk contribution** | Medium-high: Free Fire panels frequently deploy proxy DLLs or custom helper DLLs alongside portable EXEs. |

## Category: `network`

### DE-NET-001 — Unsigned/staged process with established outbound connection

| Aspect | Detail |
|---|---|
| **What** | A process whose binary is unsigned or staged in a temp dir holds an ESTABLISHED connection. |
| **Where** | TCP connection table joined with process + signature data. |
| **Evidence** | Network evidence + process + signature evidence. |
| **Base confidence** | 0.7 |
| **Severity** | 6.0 / 10 |
| **Risk contribution** | Medium-high: C2/auth server for panel loaders; benign portable tools can false-positive → dampening applied. |

### DE-NET-002 — Suspicious MitM proxy or TLS interception root certificate (Fiddler / mitmproxy)

| Aspect | Detail |
|---|---|
| **What** | Local HTTP proxy settings or Trusted Root certificates matching Fiddler, mitmproxy, Charles, or Burp were detected. |
| **Where** | WinInet Proxy settings + CurrentUser Trusted Root Certificate Store. |
| **Evidence** | Proxy server config or root certificate Subject/Thumbprint. |
| **Base confidence** | 0.82 |
| **Severity** | 7.0 / 10 |
| **Risk contribution** | Medium-high: frequently used to inspect, intercept, or spoof KeyAuth/anti-cheat server responses. |

## Category: `persistence`

### DE-KRN-006 — Kernel persistence: non-standard driver path or ServiceDll hijack

| Aspect | Detail |
|---|---|
| **What** | A Boot/System/Auto driver resides outside System32\drivers or a svchost ServiceDll points outside System32. |
| **Where** | HKLM\SYSTEM\CurrentControlSet\Services. |
| **Evidence** | Driver/Registry persistence evidence + Authenticode status. |
| **Base confidence** | 0.8 |
| **Severity** | 7.5 / 10 |
| **Risk contribution** | High: unauthorized boot-time persistence or ServiceDll injection. |

### DE-PERS-001 — Run key pointing at writable/shared location

| Aspect | Detail |
|---|---|
| **What** | An autorun (Run/RunOnce) value starts a binary from Temp/Public/AppData. |
| **Where** | HKLM/HKCU Run keys. |
| **Evidence** | Registry evidence (hive/key/value/data). |
| **Base confidence** | 0.8 |
| **Severity** | 7.0 / 10 |
| **Risk contribution** | High: boots with the user session on every logon. |

### DE-PERS-002 — IFEO debugger hijack

| Aspect | Detail |
|---|---|
| **What** | Image File Execution Options sets a Debugger for an image — execution redirection. |
| **Where** | HKLM\...\Image File Execution Options\<image>. |
| **Evidence** | Registry evidence for the IFEO subkey. |
| **Base confidence** | 0.9 |
| **Severity** | 9.0 / 10 |
| **Risk contribution** | Very high when the debugger path is not a trusted debugger (especially on the protected game). |

### DE-PERS-003 — AppInit_DLLs configured

| Aspect | Detail |
|---|---|
| **What** | AppInit_DLLs loads a DLL into every GUI process at startup. |
| **Where** | HKLM\Software\Microsoft\Windows NT\CurrentVersion\Windows. |
| **Evidence** | Registry evidence. |
| **Base confidence** | 0.75 |
| **Severity** | 7.0 / 10 |
| **Risk contribution** | High: global injection primitive (mostly disabled on modern Windows, still a red flag). |

## Category: `process_integrity`

### DE-ADB-001 — Suspicious root, Frida, GameGuardian, or .so mod inside Android emulator

| Aspect | Detail |
|---|---|
| **What** | Read-only ADB inspection of the running Android emulator found Frida, GameGuardian, Magisk/su root, or dropped .so binaries in /data/local/tmp. |
| **Where** | Emulator Android container via ADB (opt-in). |
| **Evidence** | ADB read-only shell inspection telemetry. |
| **Base confidence** | 0.9 |
| **Severity** | 8.5 / 10 |
| **Risk contribution** | Very high: direct in-emulator hooking/memory editing framework targeting Free Fire. |

### DE-FF-001 — Transparent topmost overlay or Free Fire panel window

| Aspect | Detail |
|---|---|
| **What** | A 3rd-party process owns a transparent topmost overlay window or a window titled as a cheat/panel tool. |
| **Where** | Top-level window enumeration (user32.EnumWindows). |
| **Evidence** | Overlay window metadata + owning process evidence. |
| **Base confidence** | 0.8 |
| **Severity** | 7.5 / 10 |
| **Risk contribution** | High: external ESP/aimbot panels draw WS_EX_TOPMOST+WS_EX_LAYERED+WS_EX_TRANSPARENT overlays or panel GUIs. |

### DE-MAC-001 — Macro, AutoHotkey, or automated recoil/input script detected

| Aspect | Detail |
|---|---|
| **What** | AutoHotkey, Python input automation (pynput/pyautogui), TinyTask, or .ahk/.amc macro scripts were detected. |
| **Where** | Running processes + Downloads/Desktop/Documents + execution artifacts. |
| **Evidence** | Process or staged macro script artifact. |
| **Base confidence** | 0.78 |
| **Severity** | 6.0 / 10 |
| **Risk contribution** | Medium-high: used for automated drag/headshot/no-recoil macros in Free Fire. |

### DE-PROC-001 — Unsigned executable outside trusted directories

| Aspect | Detail |
|---|---|
| **What** | A running executable has no valid Authenticode signature and lives outside trusted OS directories. |
| **Where** | Process inventory (path of the image). |
| **Evidence** | Process evidence + Authenticode status evidence for the same path. |
| **Base confidence** | 0.6 |
| **Severity** | 4.0 / 10 |
| **Risk contribution** | Weak on its own; gains weight only when corroborated (modules, PE anomalies, network, telemetry). |

### DE-PROC-002 — Executable running from world-writable/shared location

| Aspect | Detail |
|---|---|
| **What** | Code executes from Users\Public, Temp, INetCache, or PyInstaller _MEI staging — classic dropper/panel staging areas. |
| **Where** | Process inventory + file path. |
| **Evidence** | Process evidence; path string; signature status when present. |
| **Base confidence** | 0.7 |
| **Severity** | 6.0 / 10 |
| **Risk contribution** | Medium: legitimate installers sometimes stage here, so confidence stays moderate. |

### DE-PROC-003 — Unsigned 3rd-party executable running from user or portable folder

| Aspect | Detail |
|---|---|
| **What** | An unsigned 3rd-party executable runs from Downloads, Desktop, Documents, AppData, or outside standard install roots. |
| **Where** | Process inventory + Authenticode signature verification. |
| **Evidence** | Process evidence + signature evidence. |
| **Base confidence** | 0.65 |
| **Severity** | 4.5 / 10 |
| **Risk contribution** | Low-medium alone (portable tools exist); escalates strongly when paired with PE packer, overlay, or injection traits. |

## Category: `scheduled_task`

### DE-TASK-001 — Scheduled task executing from temp

| Aspect | Detail |
|---|---|
| **What** | A scheduled task's action runs a binary staged in Temp/AppData temp. |
| **Where** | Task Scheduler registrations (XML / TaskCache). |
| **Evidence** | Task evidence (actions string). |
| **Base confidence** | 0.75 |
| **Severity** | 7.0 / 10 |
| **Risk contribution** | High: common fileless persistence. |

## Category: `service`

### DE-SVC-001 — Service pointing at unsigned binary in writable path

| Aspect | Detail |
|---|---|
| **What** | An installed service runs an unsigned binary from Temp/Public/AppData. |
| **Where** | Service configuration (ImagePath). |
| **Evidence** | Service evidence + signature evidence for the image path. |
| **Base confidence** | 0.8 |
| **Severity** | 8.0 / 10 |
| **Risk contribution** | High: persistence with SYSTEM start. |

## Category: `signature`

### DE-SIG-001 — Broken/tampered Authenticode signature

| Aspect | Detail |
|---|---|
| **What** | Signature validation failed (HashMismatch/NotTrusted/Revoked) for a running image. |
| **Where** | Authenticode verification result for the file path. |
| **Evidence** | Signature evidence (status, publisher, chain validity). |
| **Base confidence** | 0.9 |
| **Severity** | 8.0 / 10 |
| **Risk contribution** | High: a *broken* signature (vs. absent) usually means a modified binary. |

## Category: `telemetry`

### DE-DEF-001 — Microsoft Defender exclusion on user-writable path or executable extension

| Aspect | Detail |
|---|---|
| **What** | Windows Defender excludes Downloads, Desktop, Temp, Public, drive roots, or .exe/.dll extensions from scanning. |
| **Where** | Get-MpPreference / HKLM\...\Windows Defender\Exclusions. |
| **Evidence** | Defender exclusion telemetry evidence. |
| **Base confidence** | 0.85 |
| **Severity** | 7.0 / 10 |
| **Risk contribution** | High: Free Fire panel loaders routinely instruct users to add Defender exclusions for Downloads/Temp/.exe. |

### DE-ETW-001 — Critical Windows ETW AutoLogger session stopped or disabled

| Aspect | Detail |
|---|---|
| **What** | Built-in Windows security/diagnostic ETW trace sessions (EventLog-Security, EventLog-System, Circular Kernel Context Logger) are not running. |
| **Where** | Active ETW sessions (QueryAllTracesW / logman query -ets). |
| **Evidence** | Active ETW AutoLogger inventory. |
| **Base confidence** | 0.85 |
| **Severity** | 8.0 / 10 |
| **Risk contribution** | High: stopping security/eventlog ETW providers blinds telemetry logging right before cheat execution. |

### DE-FOR-001 — Anti-forensic evidence wiping or cleaner tool detected

| Aspect | Detail |
|---|---|
| **What** | Prefetch appears wiped (<15 entries on aged OS) or anti-forensic cleaners (CCleaner/BleachBit/wevtutil/deletejournal) were executed. |
| **Where** | Prefetch directory count + execution artifacts / PSReadLine / Installed software. |
| **Evidence** | Prefetch health or cleaner execution artifact. |
| **Base confidence** | 0.85 |
| **Severity** | 8.0 / 10 |
| **Risk contribution** | High: clearing Prefetch/USN/EventLogs right before a tournament PC check is strong evasion behavior. |

### DE-FOR-002 — System clock backdating or time-tampering jump detected

| Aspect | Detail |
|---|---|
| **What** | Kernel-General Event ID 1 or USN Journal sequence timestamps show large backward/forward system clock jumps. |
| **Where** | Windows System Event Log (Kernel-General EID 1) + NTFS USN sequence. |
| **Evidence** | OldTime -> NewTime delta or non-monotonic USN sequence telemetry. |
| **Base confidence** | 0.85 |
| **Severity** | 8.0 / 10 |
| **Risk contribution** | High: turning the Windows clock back hides recent cheat runs behind fake old dates. |

### DE-FOR-003 — Scan execution freeze or wall-clock tamper attempt detected

| Aspect | Detail |
|---|---|
| **What** | Devil's Eye's runtime timing watchdog detected system clock tampering or process suspension during the active scan. |
| **Where** | Orchestrator timing & integrity watchdog. |
| **Evidence** | Monotonic vs wall-clock drift telemetry. |
| **Base confidence** | 0.9 |
| **Severity** | 8.5 / 10 |
| **Risk contribution** | High: indicates an active attempt to freeze or manipulate Devil's Eye mid-inspection. |

### DE-KRN-007 — Kernel driver load or Code Integrity enforcement telemetry event

| Aspect | Detail |
|---|---|
| **What** | Sysmon EID 6 logged an unsigned driver load, CodeIntegrity logged a blocked/failed driver (3033/3034/3076/3077), or System 7045 installed a staged service/driver. |
| **Where** | Sysmon/Operational, CodeIntegrity/Operational, System EVTX. |
| **Evidence** | Windows EVTX kernel/driver load event record. |
| **Base confidence** | 0.85 |
| **Severity** | 8.0 / 10 |
| **Risk contribution** | High: direct kernel driver load or block evidence even if driver later unloaded. |

### DE-TEL-001 — CreateRemoteThread into the protected process

| Aspect | Detail |
|---|---|
| **What** | Sysmon EID 8: another process created a thread inside the protected game/emulator. |
| **Where** | Microsoft-Windows-Sysmon/Operational. |
| **Evidence** | Event evidence (EID 8) with source/target images. |
| **Base confidence** | 0.85 |
| **Severity** | 9.0 / 10 |
| **Risk contribution** | Very high: the canonical DLL/shellcode injection signal. |

### DE-TEL-002 — High-rights process access to the protected process

| Aspect | Detail |
|---|---|
| **What** | Sysmon EID 10: a process opened the game/emulator with VM_WRITE/ALL_ACCESS/VM_OPERATION rights. |
| **Where** | Microsoft-Windows-Sysmon/Operational. |
| **Evidence** | Event evidence (EID 10) GrantedAccess. |
| **Base confidence** | 0.7 |
| **Severity** | 7.0 / 10 |
| **Risk contribution** | High: write access to game/emulator memory is the cheat primitive. |

### DE-TEL-003 — Defender detection references an observed binary

| Aspect | Detail |
|---|---|
| **What** | Microsoft Defender flagged a path that also appears in our process/service/persistence/artifact evidence. |
| **Where** | Defender Operational / Get-MpThreatDetection. |
| **Evidence** | Defender detection evidence + matching process/service/persistence/artifact evidence. |
| **Base confidence** | 0.8 |
| **Severity** | 8.0 / 10 |
| **Risk contribution** | High: independent security product corroborates our findings. |

### DE-TEL-004 — Audit log cleared or Defender real-time protection disabled

| Aspect | Detail |
|---|---|
| **What** | Windows Security/System audit logs were cleared (EID 1102/104) or Defender Real-Time Protection was disabled (EID 5001). |
| **Where** | Security, System, and Microsoft-Windows-Windows Defender/Operational EVTX channels. |
| **Evidence** | Windows Event Log anti-forensic / security-tamper event record. |
| **Base confidence** | 0.9 |
| **Severity** | 8.5 / 10 |
| **Risk contribution** | Very high: clearing event logs or turning off Defender is a strong indicator of PC-check evasion or loader prep. |

### DE-TI-001 — Online Threat-Intel (MalwareBazaar / VirusTotal) flagged binary SHA-256

| Aspect | Detail |
|---|---|
| **What** | Opt-in online SHA-256 lookup matched a known malicious family on MalwareBazaar or VirusTotal. |
| **Where** | Online hash reputation check (hash-only, no file upload). |
| **Evidence** | Threat-Intel API response tied to local SHA-256. |
| **Base confidence** | 0.92 |
| **Severity** | 9.0 / 10 |
| **Risk contribution** | Critical: independent external malware intelligence confirms known malicious binary. |

## Category: `wmi`

### DE-WMI-001 — WMI permanent subscription with script consumer

| Aspect | Detail |
|---|---|
| **What** | A __EventFilter is permanently bound to an ActiveScript/CommandLine consumer. |
| **Where** | WMI repository (root\subscription). |
| **Evidence** | Filter/consumer/binding evidence. |
| **Base confidence** | 0.7 |
| **Severity** | 7.0 / 10 |
| **Risk contribution** | High: fileless persistence used by real intrusions. |
