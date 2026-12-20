<div align="center">

# Devil's Eye

**Defensive Anti-Cheat, Kernel Posture & A-to-Z Windows Forensic Suite**

[![Build Windows EXE](https://github.com/mahdi2372/Devil-eye/actions/workflows/build-windows-exe.yml/badge.svg)](https://github.com/mahdi2372/Devil-eye/actions/workflows/build-windows-exe.yml)
[![Latest Release](https://img.shields.io/github/v/release/mahdi2372/Devil-eye?color=0ea5e9&label=Release)](https://github.com/mahdi2372/Devil-eye/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-22c55e.svg)](LICENSE)
![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0284c7)
![Rules](https://img.shields.io/badge/Detection%20Rules-56%2B%20Documented-8b5cf6)

Download the prebuilt **`DevilsEye-win64.exe`** from [Releases](https://github.com/mahdi2372/Devil-eye/releases) — double-click to launch **as Administrator** with an interactive tournament menu and **Liquid Glass Web Dashboard**.

</div>

---

> **Design Posture (Non-Negotiable):** Devil's Eye is a strictly **read-only, defensive inspection & verification** platform. It contains **no** process injection, **no** memory writes to other processes, **no** stealth persistence, **no** destructive actions, and **no** security bypasses. Every detection is explainable and backed by traceable SQLite evidence records.

---

## Double-Click Launcher (Auto-Admin + Menu)

When you double-click `DevilsEye.exe` (or run `python -m devils_eye` with no subcommand):
1. On Windows, Devil's Eye automatically triggers a **UAC Administrator prompt** (`--no-elevate` skips) so NTFS USN Journal, MFT records, live process handles, RAM strings, and boot/kernel telemetry run at full depth — degrading gracefully if UAC is declined.
2. An interactive console menu opens with full control:

While a scan runs, the console and dashboard show the animated Devil's Eye, a moving indeterminate scan bar, and elapsed time. The scan does not display a guessed completion percentage; dashboard scan failures are shown as errors.

| Option | Action | Best For |
|---|---|---|
| `[1]` | **Quick Scan + Liquid Glass Dashboard** | Fast check of running processes, DLLs, handles & browser UI |
| `[2]` | **Full A-to-Z Forensic Audit + Dashboard** | Tournament PC-Check: Day-1 timeline, Prefetch, PCA, ShimCache, USN, MFT, USB, RAM |
| `[3]` | **Ultra Power Pack + Dashboard** | Forensic + opt-in **Live C++ ETW Capture** + **ADB Emulator Check** + **Threat Intel** + optional HMAC Seal |
| `[4]` | **Live Real-Time Monitor Loop** | Continuous 10s sweeps flagging newly launched tools / overlays / handles |
| `[5]` | **Liquid Glass Web Dashboard Only** | Opens browser UI (`127.0.0.1:8080`) with toggles for ETW, ADB, Threat Intel & Auto-Monitor |
| `[6]` | **Offline Mounted Drive / Image Scanner** | Scans a secondary drive (`E:\`) or triage dump (`Amcache.hve`, `SYSTEM`/`SOFTWARE`, `PCA`, `SRUM`) |
| `[7]` | **Export Forensic ZIP Bundle** | Packages signed report JSON/HTML, timeline CSV, driver CSV, `evidence.json`, and SHA-256 chain |
| `[8]` | **Verify Report / Forensic ZIP / DB Integrity** | Proves a player did not edit `PASS`/`FAIL` in Notepad or alter exported evidence |
| `[9]` | **Console-Only Forensic Summary** | Prints Tournament `PASS` / `REVIEW` / `FAIL` verdict & report paths directly in console |

---

## Capabilities (Built-In Native C++ + Python Engine)

### 1. Memory, Process, Hook & Live Handle Engine (`DevilsEyeNative.dll` + Python)
- **Process RAM Multi-Pattern Scanner (`DE-MEM-004`):** Fast O(1) indexed C++ `ReadProcessMemory` scanner (ASCII + UTF-16LE) inspecting `PcaSvc`, `DPS`, `DiagTrack`, `Dnscache`, `explorer.exe`, `SearchIndexer.exe`, `dwm.exe`, `csrss.exe`, `lsass.exe` (best-effort; reports PPL denial honestly), and Free Fire emulators (`HD-Player.exe`, `dnplayer.exe`, `MEmu.exe`, `Nox.exe`, `AndroidEmulatorEn.exe`, `MuMuPlayer.exe`). Catches `keyauth`, panel URLs, and cheat strings left in RAM even after `Shift+Delete`.
- **Module `.text` Inline Hook & Reflective PE Detector (`DE-MEM-005`):** Compares disk-backed export prologues (`ntdll.dll`, `kernel32.dll`, `kernelbase.dll`, `user32.dll`, `ws2_32.dll`) against RAM to detect detour trampolines, plus scans `MEM_PRIVATE` executable pages for unbacked `MZ/PE` headers (`DE-MEM-001`, `DE-MEM-002`).
- **Live External Handle Table (`DE-MEM-003`):** Uses `NtQuerySystemInformation(SystemExtendedHandleInformation)` in C++ to detect external processes holding `VM_READ` / `VM_WRITE` / `CREATE_THREAD` handles on emulators without needing Sysmon.
- **Free Fire Panel, KeyAuth & Overlay Hunter (`DE-AUTH-001`, `DE-FF-001`, `DE-PE-001/002`, `DE-SIG-002`):** Inspects 3rd-party `.exe`/`.dll` files for KeyAuth / Auth.gg SDK markers, DNS lookups, packers/PyInstaller bundling, proxy DLL sideloading (`version.dll`, `winmm.dll`, `dbghelp.dll`), topmost transparent panel windows, and extensible YARA-lite wildcard AOB hex rules (`config/custom_signatures.json`).

### 2. Deep Windows Forensics (Since PC Day-1 Install)
- **Day-1 System Baseline:** Windows `InstallDate`, build, `MachineGuid`, BIOS info, and user profile creation timeline.
- **Execution & Drop Traces (`DE-FILE-001/002`):** Windows 10/11 compressed Prefetch (`MAM\x04` LZXPRESS), **PCA (`PcaAppLaunchDic.txt`, `PcaGeneralDb0.txt`)**, BAM/DAM, UserAssist (ROT-13), binary **ShimCache (`AppCompatCache`)**, MUICache, **Amcache (`Amcache.hve` pure-Python `regf` parser)**, Browser downloads (Chrome/Edge/Brave/Opera/Firefox SQLite), `RunMRU`, `OpenSavePidlMRU`/`LastVisitedPidlMRU`, Recent `.lnk` targets, PowerShell history, and **SRUM (`SRUDB.dat`)** when unlocked or offline.
- **NTFS USN Journal + `$MFT` Timestomping + ADS (`DE-USN-001`, `DE-FILE-003/004`):** Ring-buffered tail scanner capturing creates, deletions, truncations, and **`old_name -> new_name` renames**; `FSCTL_GET_NTFS_FILE_RECORD` compares `$STANDARD_INFORMATION` vs `$FILE_NAME` creation times to catch timestamp forging; reads `:Zone.Identifier` (`HostUrl` from Discord/Mega/MediaFire/Telegram) and non-standard hidden NTFS streams.
- **USB & Network History:** Correlates `USBSTOR` registry history with **`C:\Windows\INF\setupapi.dev.log` plug-in timestamps**, plus non-OS firewall rules and MitM local proxy / TLS interception root certs (`Fiddler`, `mitmproxy`, `Charles`, `Burp` — **`DE-NET-002`**).
- **Anti-Forensic, Clock Backdating & Watchdog (`DE-FOR-001/002/003`):** Flags wiped Prefetch counts, cleaners (`CCleaner`/`BleachBit`/`wevtutil`/`cipher`), `Kernel-General` Event ID `1` backward clock jumps, non-monotonic USN sequence times, and mid-scan wall-clock tampering.

### 3. Kernel, UEFI Boot Chain, Input Filters & Tamper-Evident Seals
- **Boot & Kernel Integrity (`DE-KRN-001` – `DE-KRN-007`):** UEFI vs Legacy BIOS & Secure Boot variables, `bcdedit` (`testsigning`, `nointegritychecks`, `debug`), VBS / **HVCI**, Microsoft Vulnerable Driver Blocklist, **ELAM** drivers, EFI System Partition (`.efi`) inventory, **BYOVD** known vulnerable driver catalog (`config/byovd_drivers.json`), and **Cross-View** SCM vs WMI vs disk driver checks.
- **Input Filters & Hardware Macros (`DE-MAC-001/002`):** Detects AutoHotkey / TinyTask / Python recoil scripts plus `interception`, `rewasd`, `vmulti`, and `rawaccel` mouse/keyboard class filter drivers.
- **ETW Health & Opt-In Real-Time Capture (`DE-ETW-001`):** Passively verifies Windows Audit/Security AutoLoggers are running; `--etw` triggers a self-cleaning native C++ real-time trace burst (`Kernel-Process` + `DNS-Client`).
- **Tamper-Evident Hash Chain & Report Seals:** SQLite logs link every stage (`scan_begin` → `evidence_committed` → `indicators_committed` → `verdict_recorded` → `scan_finish`) via SHA-256. Every `report.json` carries a `SHA256-CHAIN` or **`--tournament-secret` `HMAC-SHA256` seal**, independently verifiable via `verify-report` and `verify-bundle`.

---

## Multi-Source Correlation Pipeline

```
Collectors (Isolated + Native C++ DLL)
   └─ Processes, Modules, Handles, RAM Strings, Module Hooks, Signatures, PE/YARA-lite,
      USN/MFT/ADS, Prefetch, PCA, ShimCache, Amcache, USB/SetupAPI, Clock/ETW, Kernel/BYOVD
        │
        ▼
Normalization Layer (HostSnapshot) ──► SQLite Evidence Store (SHA-256 Hash Chain)
        │
        ▼
Correlation Engine (Subject grouping, Process Ancestry, Multi-Source Corroboration Factor)
        │
        ▼
56+ Declarative Rules (docs/DETECTIONS.md) ──► Allowlist & Risk Scoring ──► Verdict
        │
        ▼
Sealed JSON / HTML Report + Printable Tournament Card + Liquid Glass Dashboard + ZIP Exporter
```

Single weak indicators (e.g., an unsigned portable app) stay **LOW RISK**; **HIGH RISK / CRITICAL** requires severe or multi-source corroborated evidence.

---

## CLI Quick Reference

```bash
# Interactive Windows Administrator menu (same as double-clicking DevilsEye.exe)
python -m devils_eye
python -m devils_eye --no-elevate

# Full standard or A-to-Z forensic scan
python -m devils_eye scan
python -m devils_eye forensic

# Ultra power audit (opt-in live ETW capture + ADB emulator check + MalwareBazaar hash lookup)
python -m devils_eye forensic --etw --adb-check --threat-intel

# Continuous 10-second real-time monitor loop
python -m devils_eye monitor --interval 10

# Launch Liquid Glass Dashboard directly
python -m devils_eye serve --port 8080

# Offline forensics on a mounted Windows partition or triage folder
python -m devils_eye offline --root E:\

# Seal with a Tournament Admin HMAC key, export ZIP bundle, and verify integrity
python -m devils_eye forensic --tournament-secret MY-ADMIN-KEY
python -m devils_eye verify-report data\reports\report-<id>.json --tournament-secret MY-ADMIN-KEY
python -m devils_eye export
python -m devils_eye verify-bundle data\exports\DevilsEye-Forensic-<id>.zip --tournament-secret MY-ADMIN-KEY
python -m devils_eye verify-db
```

---

## Building From Source (Windows & CI)

PyInstaller builds platform binaries natively, so Windows EXEs build on **Windows** (or automatically on GitHub Actions `windows-latest` via [`.github/workflows/build-windows-exe.yml`](.github/workflows/build-windows-exe.yml)):

```bat
:: 1) Compile native C++ helper DLL (MSVC cl.exe or MinGW g++; pure-Python fallback if skipped)
python scripts\build_native.py

:: 2) Run full unit test suite (50+ stdlib unittest checks)
python -m unittest discover -s tests -v

:: 3) Build single-file DevilsEye.exe + portable onedir package
pip install pyinstaller
python scripts\build_exe.py --onefile
python scripts\build_exe.py --no-clean
```

---

## Repository Layout

```text
native/
  devils_eye_native.cpp       Read-only C++ helper (handles, USN ring, O(1) RAM strings, hooks, MFT/ADS, ETW)
config/
  allowlist.json              Trusted publishers/directories suppression rules
  byovd_drivers.json          Known vulnerable/memory-mapping driver hashes & names
  custom_signatures.json      Extensible YARA-lite wildcard AOB hex + string signatures
  default_policy.json         Default scan targets & score thresholds
docs/
  DETECTIONS.md               Auto-generated documentation for all 56+ rules
  ARCHITECTURE.md             Pipeline & telemetry design reference
src/devils_eye/
  __main__.py                 CLI entrypoint + UAC auto-elevation router
  cli_menu.py                 Interactive Administrator launcher menu
  native/                     ctypes loader & wrappers for DevilsEyeNative.dll
  collectors/                 Isolated read-only collectors (handles, deep_forensics, forensics,
                              kernel_boot, regf_parser, offline, adb_emulator, pe_inspect, etw, ...)
  normalization/              Evidence → HostSnapshot indexer
  evidence/                   SQLite EvidenceStore + SHA-256 tamper-evident hash chain
  correlation/                Subject grouping, process ancestry & corroboration factor
  detection/                  Rule engine & 56+ forensic/memory/kernel/cheat rules
  scoring/ & verdict/         Multi-source risk scoring & verdict thresholds
  reporting/                  Sealed HTML/JSON ReportBuilder + Forensic ZIP Exporter & Verifier
  api/ & ui/                  Zero-dependency HTTP API + Liquid Glass HTML/CSS/JS dashboard
tests/                        Deterministic unit test suite (cross-platform + offline + mock telemetry)
```

---

## Safety & Transparency Guarantees

| Requirement | Enforcement |
|---|---|
| **Explicit Elevation** | Double-click auto-prompts Windows UAC (`ShellExecuteW "runas"`); declining degrades gracefully without crashing |
| **Zero Process Writes** | Never calls `WriteProcessMemory`, `VirtualAllocEx`, or `CreateRemoteThread`; handles request query/VM read only |
| **No Credential Harvesting** | Never reads LSA secrets, SAM hashes, NTDS, or DPAPI secrets |
| **No Destructive Actions** | Strictly audit & reporting — never kills, quarantines, or deletes user files |
| **Honest Telemetry Accounting** | PPL blocks (e.g. `lsass.exe`), locked live hives (`SRUDB.dat`), or non-admin limitations are reported openly and factored into confidence |
| **Cryptographic Tamper Seals** | Logs chain sequentially via SHA-256; reports & ZIPs verify against optional HMAC tournament secrets |

## License

MIT License — see [LICENSE](LICENSE) for full terms.
