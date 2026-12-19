// Devil's Eye Native Read-Only C++ Helper (Windows x64)
// Strictly read-only inspection:
//   1. de_scan_process_handles: enumerates live external handles (VM_READ/VM_WRITE/ALL_ACCESS)
//      pointing into protected game/emulator PIDs via NtQuerySystemInformation(64).
//   2. de_scan_usn_recent: reads recent NTFS USN Journal records (creates/deletes/renames)
//      for executables/DLLs/drivers/Prefetch via FSCTL_READ_USN_JOURNAL.
//   3. de_scan_aob_file: fast native masked AOB + string pattern scanner.
//
// Zero process writes, zero remote allocation, zero injection, zero bypass code.

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#define WIN32_LEAN_AND_MEAN

#include <windows.h>
#include <winioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#ifdef _MSC_VER
#define DE_EXPORT extern "C" __declspec(dllexport)
#pragma comment(lib, "advapi32.lib")
#else
#define DE_EXPORT extern "C" __declspec(dllexport)
#endif

typedef LONG NTSTATUS;
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004L)
#define SystemExtendedHandleInformation 64

#pragma pack(push, 1)
typedef struct _SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX {
    PVOID Object;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR HandleValue;
    ULONG GrantedAccess;
    USHORT CreatorBackTraceIndex;
    USHORT ObjectTypeIndex;
    ULONG HandleAttributes;
    ULONG Reserved;
} SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX;

typedef struct _SYSTEM_HANDLE_INFORMATION_EX {
    ULONG_PTR NumberOfHandles;
    ULONG_PTR Reserved;
    SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX Handles[1];
} SYSTEM_HANDLE_INFORMATION_EX;
#pragma pack(pop)

typedef NTSTATUS (WINAPI *PFN_NtQuerySystemInformation)(
    ULONG SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength
);

static void json_escape(const char* in, char* out, size_t cap) {
    size_t j = 0;
    for (size_t i = 0; in && in[i] && j + 6 < cap; ++i) {
        unsigned char c = (unsigned char)in[i];
        if (c == '"' || c == '\\') {
            out[j++] = '\\';
            out[j++] = (char)c;
        } else if (c >= 0x20 && c < 0x7f) {
            out[j++] = (char)c;
        }
    }
    out[j] = '\0';
}

static void wide_to_utf8(const wchar_t* w, char* out, int cap) {
    if (!w || cap <= 0) {
        if (cap > 0) out[0] = '\0';
        return;
    }
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, out, cap, NULL, NULL);
    if (n <= 0) out[0] = '\0';
}

static int is_interesting_ext_w(const wchar_t* name, int len) {
    if (!name || len < 4) return 0;
    const wchar_t* dot = NULL;
    for (int i = len - 1; i >= 0; --i) {
        if (name[i] == L'.') { dot = &name[i]; break; }
    }
    if (!dot) return 0;
    wchar_t ext[16] = {0};
    int k = 0;
    for (int i = 0; dot[i] && (&dot[i] - name) < len && k < 14; ++i) {
        ext[k++] = (wchar_t)towlower(dot[i]);
    }
    return wcscmp(ext, L".exe") == 0 || wcscmp(ext, L".dll") == 0 ||
           wcscmp(ext, L".sys") == 0 || wcscmp(ext, L".pf") == 0 ||
           wcscmp(ext, L".ahk") == 0 || wcscmp(ext, L".zip") == 0 ||
           wcscmp(ext, L".rar") == 0;
}

DE_EXPORT int de_ping(void) {
    return 1;
}

DE_EXPORT int de_scan_process_handles(
    const unsigned int* target_pids,
    int target_count,
    char* out_json,
    int out_cap
) {
    if (!target_pids || target_count <= 0 || !out_json || out_cap < 8) return -1;
    out_json[0] = '[';
    out_json[1] = ']';
    out_json[2] = '\0';

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return -2;
    PFN_NtQuerySystemInformation pNtQSI =
        (PFN_NtQuerySystemInformation)GetProcAddress(ntdll, "NtQuerySystemInformation");
    if (!pNtQSI) return -2;

    // Discover Process ObjectTypeIndex safely using our own process handle
    HANDLE selfDup = NULL;
    USHORT procTypeIndex = 0;
    if (DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(),
                        &selfDup, PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0)) {
        // We will determine procTypeIndex by scanning our own handle in SystemExtendedHandleInformation
    }

    ULONG bufSize = 1024 * 1024 * 4;
    void* buf = malloc(bufSize);
    if (!buf) {
        if (selfDup) CloseHandle(selfDup);
        return -3;
    }
    NTSTATUS st = 0;
    for (int tries = 0; tries < 5; ++tries) {
        ULONG retLen = 0;
        st = pNtQSI(SystemExtendedHandleInformation, buf, bufSize, &retLen);
        if (st == STATUS_INFO_LENGTH_MISMATCH) {
            bufSize = retLen + 1024 * 1024;
            void* nb = realloc(buf, bufSize);
            if (!nb) { free(buf); if (selfDup) CloseHandle(selfDup); return -3; }
            buf = nb;
            continue;
        }
        break;
    }
    if (st != 0) {
        free(buf);
        if (selfDup) CloseHandle(selfDup);
        return -4;
    }

    SYSTEM_HANDLE_INFORMATION_EX* info = (SYSTEM_HANDLE_INFORMATION_EX*)buf;
    DWORD selfPid = GetCurrentProcessId();
    if (selfDup) {
        for (ULONG_PTR i = 0; i < info->NumberOfHandles; ++i) {
            if ((DWORD)info->Handles[i].UniqueProcessId == selfPid &&
                (HANDLE)info->Handles[i].HandleValue == selfDup) {
                procTypeIndex = info->Handles[i].ObjectTypeIndex;
                break;
            }
        }
        CloseHandle(selfDup);
    }

    const ULONG INTERESTING_ACCESS = 0x0010 | 0x0020 | 0x0008 | 0x0002; // VM_READ|VM_WRITE|VM_OP|CREATE_THREAD
    int pos = 1;
    int emitted = 0;

    for (ULONG_PTR i = 0; i < info->NumberOfHandles && emitted < 128; ++i) {
        SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX* h = &info->Handles[i];
        DWORD srcPid = (DWORD)h->UniqueProcessId;
        if (srcPid <= 4 || srcPid == selfPid) continue;
        if (procTypeIndex != 0 && h->ObjectTypeIndex != procTypeIndex) continue;
        if ((h->GrantedAccess & INTERESTING_ACCESS) == 0) continue;

        HANDLE hSrc = OpenProcess(PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, srcPid);
        if (!hSrc) continue;

        HANDLE dup = NULL;
        if (DuplicateHandle(hSrc, (HANDLE)h->HandleValue, GetCurrentProcess(), &dup,
                            PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0)) {
            DWORD targetPid = GetProcessId(dup);
            int matched = 0;
            for (int t = 0; t < target_count; ++t) {
                if (target_pids[t] == targetPid) { matched = 1; break; }
            }
            if (matched && srcPid != targetPid) {
                wchar_t wpath[MAX_PATH] = {0};
                DWORD plen = MAX_PATH;
                QueryFullProcessImageNameW(hSrc, 0, wpath, &plen);
                char u8[MAX_PATH * 3] = {0};
                char esc[MAX_PATH * 3] = {0};
                wide_to_utf8(wpath, u8, sizeof(u8));
                json_escape(u8, esc, sizeof(esc));

                char item[1024];
                int n = snprintf(
                    item, sizeof(item),
                    "%s{\"source_pid\":%lu,\"target_pid\":%lu,\"access\":\"0x%08lX\",\"source_path\":\"%s\"}",
                    (emitted > 0 ? "," : ""),
                    (unsigned long)srcPid,
                    (unsigned long)targetPid,
                    (unsigned long)h->GrantedAccess,
                    esc
                );
                if (n > 0 && pos + n + 4 < out_cap) {
                    memcpy(out_json + pos, item, (size_t)n);
                    pos += n;
                    emitted++;
                }
            }
            CloseHandle(dup);
        }
        CloseHandle(hSrc);
    }
    out_json[pos++] = ']';
    out_json[pos] = '\0';
    free(buf);
    return emitted;
}

DE_EXPORT int de_scan_usn_recent(
    wchar_t drive_letter,
    int max_records,
    char* out_json,
    int out_cap
) {
    if (!out_json || out_cap < 8) return -1;
    out_json[0] = '[';
    out_json[1] = ']';
    out_json[2] = '\0';

    wchar_t volPath[16];
    swprintf(volPath, 16, L"\\\\.\\%wc:", drive_letter);
    HANDLE hVol = CreateFileW(
        volPath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, 0, NULL
    );
    if (hVol == INVALID_HANDLE_VALUE) return -2;

    USN_JOURNAL_DATA_V0 journalData;
    DWORD bytesRet = 0;
    if (!DeviceIoControl(hVol, FSCTL_QUERY_USN_JOURNAL, NULL, 0,
                         &journalData, sizeof(journalData), &bytesRet, NULL)) {
        CloseHandle(hVol);
        return -3;
    }

    // Read only the most recent ~8 MB of the USN journal so scan completes in <0.5s
    USN startUsn = journalData.FirstUsn;
    const LONGLONG TAIL_WINDOW = 8LL * 1024LL * 1024LL;
    if (journalData.NextUsn > TAIL_WINDOW && (journalData.NextUsn - TAIL_WINDOW) > startUsn) {
        startUsn = journalData.NextUsn - TAIL_WINDOW;
    }

    READ_USN_JOURNAL_DATA_V0 readData;
    memset(&readData, 0, sizeof(readData));
    readData.StartUsn = startUsn;
    readData.ReasonMask = USN_REASON_FILE_CREATE | USN_REASON_FILE_DELETE | USN_REASON_RENAME_NEW_NAME;
    readData.ReturnOnlyOnClose = 0;
    readData.Timeout = 0;
    readData.BytesToWaitFor = 0;
    readData.UsnJournalID = journalData.UsnJournalID;

    const DWORD BUF_SZ = 65536;
    BYTE* buffer = (BYTE*)malloc(BUF_SZ);
    if (!buffer) { CloseHandle(hVol); return -4; }

    int pos = 1;
    int emitted = 0;
    int iterations = 0;
    const int cap = (max_records > 0 && max_records < 400) ? max_records : 250;

    while (iterations++ < 250 && emitted < cap) {
        DWORD dwBytes = 0;
        if (!DeviceIoControl(hVol, FSCTL_READ_USN_JOURNAL, &readData, sizeof(readData),
                             buffer, BUF_SZ, &dwBytes, NULL) || dwBytes <= sizeof(USN)) {
            break;
        }
        USN nextUsn = *(USN*)buffer;
        DWORD offset = sizeof(USN);
        while (offset + sizeof(USN_RECORD_V2) <= dwBytes && emitted < cap) {
            USN_RECORD_V2* rec = (USN_RECORD_V2*)(buffer + offset);
            if (rec->RecordLength == 0 || offset + rec->RecordLength > dwBytes) break;
            if (rec->MajorVersion == 2 && rec->FileNameLength > 0) {
                int chars = rec->FileNameLength / sizeof(wchar_t);
                wchar_t* wname = (wchar_t*)((BYTE*)rec + rec->FileNameOffset);
                if (is_interesting_ext_w(wname, chars)) {
                    wchar_t wcopy[260] = {0};
                    int cpy = chars < 259 ? chars : 259;
                    memcpy(wcopy, wname, (size_t)cpy * sizeof(wchar_t));
                    wcopy[cpy] = L'\0';
                    char u8[780] = {0};
                    char esc[780] = {0};
                    wide_to_utf8(wcopy, u8, sizeof(u8));
                    json_escape(u8, esc, sizeof(esc));

                    FILETIME ft;
                    ft.dwLowDateTime = (DWORD)(rec->TimeStamp.QuadPart & 0xFFFFFFFF);
                    ft.dwHighDateTime = (DWORD)((rec->TimeStamp.QuadPart >> 32) & 0xFFFFFFFF);
                    ULARGE_INTEGER uli;
                    uli.LowPart = ft.dwLowDateTime;
                    uli.HighPart = ft.dwHighDateTime;

                    char item[1024];
                    int n = snprintf(
                        item, sizeof(item),
                        "%s{\"name\":\"%s\",\"reason\":%lu,\"ft\":%llu,\"usn\":%lld}",
                        (emitted > 0 ? "," : ""),
                        esc,
                        (unsigned long)rec->Reason,
                        (unsigned long long)uli.QuadPart,
                        (long long)rec->Usn
                    );
                    if (n > 0 && pos + n + 4 < out_cap) {
                        memcpy(out_json + pos, item, (size_t)n);
                        pos += n;
                        emitted++;
                    }
                }
            }
            offset += rec->RecordLength;
        }
        if (nextUsn <= readData.StartUsn) break;
        readData.StartUsn = nextUsn;
    }

    out_json[pos++] = ']';
    out_json[pos] = '\0';
    free(buffer);
    CloseHandle(hVol);
    return emitted;
}
