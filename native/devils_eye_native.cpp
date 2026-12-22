// Devil's Eye Native Read-Only C++ Helper (Windows x64)
// Strictly read-only inspection (version 0.6.0):
//   1. de_scan_process_handles: enumerates live external handles (VM_READ/VM_WRITE/ALL_ACCESS)
//      pointing into protected game/emulator PIDs via NtQuerySystemInformation(64).
//   2. de_scan_usn_recent: ring-buffered recent NTFS USN Journal reader capturing creates,
//      deletes, truncations, and old->new rename pairs up to NextUsn.
//   3. de_scan_process_strings: fast read-only VirtualQueryEx + ReadProcessMemory RAM string
//      scanner (ASCII + UTF-16LE case-insensitive multi-pattern) across service/user/game RAM.
//   4. de_check_module_integrity: compares exported function prologues (disk vs RAM) for
//      inline detours/hooks + scans MEM_PRIVATE executable regions for reflective PE headers.
//   5. de_inspect_file_ntfs: inspects NTFS Alternate Data Streams (including Zone.Identifier)
//      and reads raw NTFS MFT $STANDARD_INFORMATION vs $FILE_NAME CreationTime to detect
//      timestomping (FSCTL_GET_NTFS_FILE_RECORD).
//   6. de_query_active_etw & de_capture_etw_burst: queries running ETW AutoLoggers (blindness check)
//      and performs opt-in bounded real-time Kernel-Process / DNS / PowerShell ETW capture.
//
// Zero process memory writes, zero remote allocation, zero injection, zero bypass code.

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#define WIN32_LEAN_AND_MEAN

#include <windows.h>
#include <winioctl.h>
#include <evntrace.h>
#include <evntcons.h>
#include <psapi.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <wctype.h>

#ifdef _MSC_VER
#define DE_EXPORT extern "C" __declspec(dllexport)
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "crypt32.lib")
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
        } else if (c == '\n') {
            out[j++] = ' ';
        } else if (c == '\r' || c == '\t') {
            out[j++] = ' ';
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
           wcscmp(ext, L".rar") == 0 || wcscmp(ext, L".7z") == 0 ||
           wcscmp(ext, L".lnk") == 0 || wcscmp(ext, L".bat") == 0 ||
           wcscmp(ext, L".ps1") == 0 || wcscmp(ext, L".tmp") == 0;
}

DE_EXPORT int de_ping(void) {
    return 1;
}

// --------------------------------------------------------------------------
// 1. Live Cross-Process Handle Enumeration (NtQuerySystemInformation)
// --------------------------------------------------------------------------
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

    HANDLE selfDup = NULL;
    USHORT procTypeIndex = 0;
    DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(),
                    &selfDup, PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0);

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

    const ULONG INTERESTING_ACCESS = 0x0010 | 0x0020 | 0x0008 | 0x0002;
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

// --------------------------------------------------------------------------
// 2. Ring-Buffered NTFS USN Journal Reader (captures newest tail + renames)
// --------------------------------------------------------------------------
typedef struct _DE_USN_ITEM {
    char name[384];
    char old_name[384];
    DWORD reason;
    ULONGLONG ft;
    LONGLONG usn;
    DWORDLONG frn;
} DE_USN_ITEM;

typedef struct _DE_RENAME_TRACK {
    DWORDLONG frn;
    char old_name[384];
} DE_RENAME_TRACK;

DE_EXPORT int de_scan_usn_recent(
    wchar_t drive_letter,
    int max_records,
    char* out_json,
    int out_cap
) {
    if (!out_json || out_cap < 8 || !iswalpha(drive_letter)) return -1;
    out_json[0] = '[';
    out_json[1] = ']';
    out_json[2] = '\0';

    wchar_t volPath[16];
    swprintf(volPath, 16, L"\\\\.\\%wc:", (wchar_t)towupper(drive_letter));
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

    USN startUsn = journalData.FirstUsn;
    const LONGLONG TAIL_WINDOW = 64LL * 1024LL * 1024LL;
    if (journalData.NextUsn > TAIL_WINDOW && (journalData.NextUsn - TAIL_WINDOW) > startUsn) {
        startUsn = journalData.NextUsn - TAIL_WINDOW;
    }

    READ_USN_JOURNAL_DATA_V0 readData;
    memset(&readData, 0, sizeof(readData));
    readData.StartUsn = startUsn;
    readData.ReasonMask =
        USN_REASON_FILE_CREATE | USN_REASON_FILE_DELETE |
        USN_REASON_DATA_TRUNCATION | USN_REASON_RENAME_OLD_NAME | USN_REASON_RENAME_NEW_NAME;
    readData.ReturnOnlyOnClose = 0;
    readData.Timeout = 0;
    readData.BytesToWaitFor = 0;
    readData.UsnJournalID = journalData.UsnJournalID;

    const DWORD BUF_SZ = 65536;
    BYTE* buffer = (BYTE*)malloc(BUF_SZ);
    const int cap = (max_records > 0 && max_records <= 400) ? max_records : 300;
    DE_USN_ITEM* ring = (DE_USN_ITEM*)calloc((size_t)cap, sizeof(DE_USN_ITEM));
    DE_RENAME_TRACK* renames = (DE_RENAME_TRACK*)calloc(256, sizeof(DE_RENAME_TRACK));
    if (!buffer || !ring || !renames) {
        free(buffer); free(ring); free(renames); CloseHandle(hVol);
        return -4;
    }

    int ring_idx = 0;
    int ring_total = 0;
    int rename_idx = 0;
    int iterations = 0;

    while (iterations++ < 1536) {
        DWORD dwBytes = 0;
        if (!DeviceIoControl(hVol, FSCTL_READ_USN_JOURNAL, &readData, sizeof(readData),
                             buffer, BUF_SZ, &dwBytes, NULL) || dwBytes <= sizeof(USN)) {
            break;
        }
        USN nextUsn = *(USN*)buffer;
        DWORD offset = sizeof(USN);
        while (offset + sizeof(USN_RECORD_V2) <= dwBytes) {
            USN_RECORD_V2* rec = (USN_RECORD_V2*)(buffer + offset);
            if (rec->RecordLength == 0 || offset + rec->RecordLength > dwBytes) break;
            if (rec->MajorVersion == 2 && rec->FileNameLength > 0) {
                int chars = rec->FileNameLength / sizeof(wchar_t);
                wchar_t* wname = (wchar_t*)((BYTE*)rec + rec->FileNameOffset);
                wchar_t wcopy[260] = {0};
                int cpy = chars < 259 ? chars : 259;
                memcpy(wcopy, wname, (size_t)cpy * sizeof(wchar_t));
                wcopy[cpy] = L'\0';
                char u8[384] = {0};
                wide_to_utf8(wcopy, u8, sizeof(u8));

                if (rec->Reason & USN_REASON_RENAME_OLD_NAME) {
                    DE_RENAME_TRACK* rt = &renames[rename_idx % 256];
                    rt->frn = rec->FileReferenceNumber;
                    snprintf(rt->old_name, sizeof(rt->old_name), "%s", u8);
                    rename_idx++;
                }

                char matched_old[384] = {0};
                if (rec->Reason & USN_REASON_RENAME_NEW_NAME) {
                    int back = rename_idx < 256 ? rename_idx : 256;
                    for (int k = 1; k <= back; ++k) {
                        DE_RENAME_TRACK* rt = &renames[(rename_idx - k) % 256];
                        if (rt->frn == rec->FileReferenceNumber) {
                            snprintf(matched_old, sizeof(matched_old), "%s", rt->old_name);
                            break;
                        }
                    }
                }

                int interesting = is_interesting_ext_w(wname, chars);
                if (!interesting && matched_old[0]) {
                    wchar_t wold[384] = {0};
                    MultiByteToWideChar(CP_UTF8, 0, matched_old, -1, wold, 384);
                    interesting = is_interesting_ext_w(wold, (int)wcslen(wold));
                }

                if (interesting && !(rec->Reason == USN_REASON_RENAME_OLD_NAME)) {
                    DE_USN_ITEM* slot = &ring[ring_idx % cap];
                    snprintf(slot->name, sizeof(slot->name), "%s", u8);
                    snprintf(slot->old_name, sizeof(slot->old_name), "%s", matched_old);
                    slot->reason = rec->Reason;
                    ULARGE_INTEGER uli;
                    uli.LowPart = (DWORD)(rec->TimeStamp.QuadPart & 0xFFFFFFFF);
                    uli.HighPart = (DWORD)((rec->TimeStamp.QuadPart >> 32) & 0xFFFFFFFF);
                    slot->ft = uli.QuadPart;
                    slot->usn = rec->Usn;
                    slot->frn = rec->FileReferenceNumber;
                    ring_idx++;
                    ring_total++;
                }
            }
            offset += rec->RecordLength;
        }
        if (nextUsn <= readData.StartUsn) break;
        readData.StartUsn = nextUsn;
    }

    int count = ring_total < cap ? ring_total : cap;
    int start_pos = ring_total <= cap ? 0 : (ring_idx % cap);
    int pos = 1;
    int emitted = 0;

    for (int i = 0; i < count; ++i) {
        DE_USN_ITEM* it = &ring[(start_pos + i) % cap];
        char escName[512] = {0};
        char escOld[512] = {0};
        json_escape(it->name, escName, sizeof(escName));
        json_escape(it->old_name, escOld, sizeof(escOld));

        char item[1400];
        int n = snprintf(
            item, sizeof(item),
            "%s{\"name\":\"%s\",\"old_name\":\"%s\",\"reason\":%lu,\"ft\":%llu,\"usn\":%lld}",
            (emitted > 0 ? "," : ""),
            escName, escOld,
            (unsigned long)it->reason,
            (unsigned long long)it->ft,
            (long long)it->usn
        );
        if (n > 0 && pos + n + 4 < out_cap) {
            memcpy(out_json + pos, item, (size_t)n);
            pos += n;
            emitted++;
        }
    }

    out_json[pos++] = ']';
    out_json[pos] = '\0';
    free(buffer);
    free(ring);
    free(renames);
    CloseHandle(hVol);
    return emitted;
}

// --------------------------------------------------------------------------
// 3. Process RAM Multi-Pattern String Scanner (ASCII + UTF-16LE)
// --------------------------------------------------------------------------
typedef struct _DE_PATTERN {
    char raw[128];
    char lower_ascii[128];
    unsigned char utf16_lower[256];
    int len;
    int is_word;
} DE_PATTERN;

static inline bool is_ascii_word_char(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
}

static int parse_patterns(const char* patterns_nl, DE_PATTERN* pats, int max_pats) {
    int count = 0;
    const char* p = patterns_nl;
    while (p && *p && count < max_pats) {
        const char* nl = strchr(p, '\n');
        size_t slen = nl ? (size_t)(nl - p) : strlen(p);
        while (slen > 0 && (p[slen - 1] == '\r' || p[slen - 1] == ' ')) slen--;
        if (slen >= 4 && slen < 120) {
            DE_PATTERN* dp = &pats[count];
            memcpy(dp->raw, p, slen);
            dp->raw[slen] = '\0';
            dp->len = (int)slen;
            bool all_alnum = true;
            for (size_t i = 0; i < slen; ++i) {
                char c = (char)tolower((unsigned char)p[i]);
                dp->lower_ascii[i] = c;
                dp->utf16_lower[i * 2] = (unsigned char)c;
                dp->utf16_lower[i * 2 + 1] = 0;
                if (!is_ascii_word_char((unsigned char)c)) all_alnum = false;
            }
            dp->lower_ascii[slen] = '\0';
            dp->is_word = (all_alnum && slen <= 12) ? 1 : 0;
            count++;
        }
        if (!nl) break;
        p = nl + 1;
    }
    return count;
}

static void extract_ascii_context(const BYTE* buf, SIZE_T sz, SIZE_T idx, char* out, size_t cap) {
    SIZE_T s = idx > 28 ? idx - 28 : 0;
    SIZE_T e = idx + 64 < sz ? idx + 64 : sz;
    size_t j = 0;
    for (SIZE_T k = s; k < e && j + 2 < cap; ++k) {
        unsigned char c = buf[k];
        if (c >= 0x20 && c < 0x7f) out[j++] = (char)c;
        else out[j++] = ' ';
    }
    out[j] = '\0';
}

static void extract_utf16_context(const BYTE* buf, SIZE_T sz, SIZE_T idx, char* out, size_t cap) {
    SIZE_T s = idx > 40 ? idx - 40 : 0;
    SIZE_T e = idx + 110 < sz ? idx + 110 : sz;
    size_t j = 0;
    for (SIZE_T k = s; k + 1 < e && j + 2 < cap; k += 2) {
        unsigned char lo = buf[k];
        unsigned char hi = buf[k + 1];
        if (hi == 0 && lo >= 0x20 && lo < 0x7f) out[j++] = (char)lo;
        else out[j++] = ' ';
    }
    out[j] = '\0';
}

DE_EXPORT int de_scan_process_strings(
    const unsigned int* pids,
    int pid_count,
    const char* patterns_nl,
    char* out_json,
    int out_cap
) {
    if (!pids || pid_count <= 0 || !patterns_nl || !out_json || out_cap < 32) return -1;
    DE_PATTERN* pats = (DE_PATTERN*)calloc(96, sizeof(DE_PATTERN));
    if (!pats) return -2;
    int npats = parse_patterns(patterns_nl, pats, 96);
    if (npats <= 0) {
        free(pats);
        snprintf(out_json, (size_t)out_cap, "{\"hits\":[],\"denied\":[]}");
        return 0;
    }

    // Build O(1) first-byte index so 98%+ of chunk bytes take 1 array lookup
    int ascii_head[256];
    int ascii_next[96];
    int utf16_head[256];
    int utf16_next[96];
    for (int i = 0; i < 256; ++i) { ascii_head[i] = -1; utf16_head[i] = -1; }
    for (int k = npats - 1; k >= 0; --k) {
        unsigned char fc = (unsigned char)pats[k].lower_ascii[0];
        ascii_next[k] = ascii_head[fc];
        ascii_head[fc] = k;
        utf16_next[k] = utf16_head[fc];
        utf16_head[fc] = k;
    }

    const SIZE_T CHUNK_SZ = 2ULL * 1024ULL * 1024ULL;
    BYTE* chunk = (BYTE*)malloc(CHUNK_SZ);
    BYTE* lower = (BYTE*)malloc(CHUNK_SZ);
    char* hits_buf = (char*)malloc((size_t)out_cap);
    char* denied_buf = (char*)malloc(8192);
    if (!chunk || !lower || !hits_buf || !denied_buf) {
        free(pats); free(chunk); free(lower); free(hits_buf); free(denied_buf);
        return -2;
    }

    int hpos = 0, dpos = 0;
    int hit_count = 0, denied_count = 0;
    ULONGLONG t_start = GetTickCount64();

    for (int pi = 0; pi < pid_count && hit_count < 160; ++pi) {
        if ((GetTickCount64() - t_start) > 8000ULL) break;
        ULONGLONG proc_start = GetTickCount64();
        DWORD pid = (DWORD)pids[pi];
        if (pid <= 4 || pid == GetCurrentProcessId()) continue;

        HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
        if (!hProc) {
            if (denied_count < 32) {
                char ditem[64];
                int dn = snprintf(ditem, sizeof(ditem), "%s%lu", denied_count > 0 ? "," : "", (unsigned long)pid);
                if (dn > 0 && dpos + dn < 8000) {
                    memcpy(denied_buf + dpos, ditem, (size_t)dn);
                    dpos += dn;
                    denied_count++;
                }
            }
            continue;
        }

        wchar_t wimg[MAX_PATH] = {0};
        DWORD plen = MAX_PATH;
        QueryFullProcessImageNameW(hProc, 0, wimg, &plen);
        char pimg[MAX_PATH * 3] = {0};
        char escImg[MAX_PATH * 3] = {0};
        wide_to_utf8(wimg, pimg, sizeof(pimg));
        json_escape(pimg, escImg, sizeof(escImg));

        MEMORY_BASIC_INFORMATION mbi;
        BYTE* addr = NULL;
        SIZE_T totalRead = 0;
        const SIZE_T MAX_PROC_READ = 32ULL * 1024ULL * 1024ULL;
        int proc_hits = 0;
        unsigned char pat_seen[96];
        memset(pat_seen, 0, sizeof(pat_seen));

        while (VirtualQueryEx(hProc, addr, &mbi, sizeof(mbi)) == sizeof(mbi)) {
            BYTE* next = (BYTE*)mbi.BaseAddress + mbi.RegionSize;
            if (totalRead >= MAX_PROC_READ || proc_hits >= 16 ||
                (GetTickCount64() - proc_start) > 320ULL ||
                (GetTickCount64() - t_start) > 8000ULL) break;

            int readable = (mbi.State == MEM_COMMIT) &&
                           !(mbi.Protect & PAGE_GUARD) &&
                           !(mbi.Protect & PAGE_NOACCESS) &&
                           (mbi.Type == MEM_PRIVATE || mbi.Type == MEM_MAPPED) &&
                           (mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE));
            if (readable && mbi.RegionSize > 0 && mbi.RegionSize <= 32ULL * 1024ULL * 1024ULL) {
                SIZE_T toRead = mbi.RegionSize < CHUNK_SZ ? mbi.RegionSize : CHUNK_SZ;
                SIZE_T got = 0;
                if (ReadProcessMemory(hProc, mbi.BaseAddress, chunk, toRead, &got) && got > 16) {
                    totalRead += got;
                    for (SIZE_T i = 0; i < got; ++i) {
                        unsigned char b = chunk[i];
                        lower[i] = (b >= 'A' && b <= 'Z') ? (unsigned char)(b + 32) : b;
                    }

                    for (SIZE_T i = 0; i + 4 <= got && proc_hits < 16 && hit_count < 160; ++i) {
                        unsigned char b = lower[i];
                        int k = ascii_head[b];
                        while (k >= 0) {
                            if (!pat_seen[k]) {
                                DE_PATTERN* dp = &pats[k];
                                if (i + (SIZE_T)dp->len <= got &&
                                    memcmp(lower + i, dp->lower_ascii, (size_t)dp->len) == 0) {
                                    bool bound_ok = true;
                                    if (dp->is_word) {
                                        if (i > 0 && is_ascii_word_char(lower[i - 1])) bound_ok = false;
                                        if (i + (SIZE_T)dp->len < got && is_ascii_word_char(lower[i + (SIZE_T)dp->len])) bound_ok = false;
                                    }
                                    if (!bound_ok) { k = ascii_next[k]; continue; }
                                    pat_seen[k] = 1;
                                    char ctxRaw[180] = {0}, escPat[256] = {0}, escCtx[320] = {0};
                                    extract_ascii_context(chunk, got, i, ctxRaw, sizeof(ctxRaw));
                                    json_escape(dp->raw, escPat, sizeof(escPat));
                                    json_escape(ctxRaw, escCtx, sizeof(escCtx));
                                    char item[1400];
                                    int hn = snprintf(
                                        item, sizeof(item),
                                        "%s{\"pid\":%lu,\"process\":\"%s\",\"pattern\":\"%s\",\"encoding\":\"ascii\",\"addr\":\"0x%p\",\"context\":\"%s\"}",
                                        (hit_count > 0 ? "," : ""),
                                        (unsigned long)pid, escImg, escPat, (void*)((BYTE*)mbi.BaseAddress + i), escCtx
                                    );
                                    if (hn > 0 && hpos + hn + 256 < out_cap) {
                                        memcpy(hits_buf + hpos, item, (size_t)hn);
                                        hpos += hn;
                                        hit_count++;
                                        proc_hits++;
                                    }
                                }
                            }
                            k = ascii_next[k];
                        }

                        if (i + 1 < got && chunk[i + 1] == 0) {
                            int uk = utf16_head[b];
                            while (uk >= 0) {
                                if (!pat_seen[uk]) {
                                    DE_PATTERN* dp = &pats[uk];
                                    if (i + (SIZE_T)(dp->len * 2) <= got &&
                                        memcmp(lower + i, dp->utf16_lower, (size_t)(dp->len * 2)) == 0) {
                                        bool bound_ok = true;
                                        if (dp->is_word) {
                                            if (i >= 2 && chunk[i - 1] == 0 && is_ascii_word_char(lower[i - 2])) bound_ok = false;
                                            if (i + (SIZE_T)(dp->len * 2) + 1 < got &&
                                                chunk[i + (SIZE_T)(dp->len * 2) + 1] == 0 &&
                                                is_ascii_word_char(lower[i + (SIZE_T)(dp->len * 2)])) bound_ok = false;
                                        }
                                        if (!bound_ok) { uk = utf16_next[uk]; continue; }
                                        pat_seen[uk] = 1;
                                        char ctxRaw[180] = {0}, escPat[256] = {0}, escCtx[320] = {0};
                                        extract_utf16_context(chunk, got, i, ctxRaw, sizeof(ctxRaw));
                                        json_escape(dp->raw, escPat, sizeof(escPat));
                                        json_escape(ctxRaw, escCtx, sizeof(escCtx));
                                        char item[1400];
                                        int hn = snprintf(
                                            item, sizeof(item),
                                            "%s{\"pid\":%lu,\"process\":\"%s\",\"pattern\":\"%s\",\"encoding\":\"utf16le\",\"addr\":\"0x%p\",\"context\":\"%s\"}",
                                            (hit_count > 0 ? "," : ""),
                                            (unsigned long)pid, escImg, escPat, (void*)((BYTE*)mbi.BaseAddress + i), escCtx
                                        );
                                        if (hn > 0 && hpos + hn + 256 < out_cap) {
                                            memcpy(hits_buf + hpos, item, (size_t)hn);
                                            hpos += hn;
                                            hit_count++;
                                            proc_hits++;
                                        }
                                    }
                                }
                                uk = utf16_next[uk];
                            }
                        }
                    }
                }
            }
            if (next <= addr) break;
            addr = next;
        }
        CloseHandle(hProc);
    }
    hits_buf[hpos] = '\0';
    denied_buf[dpos] = '\0';
    snprintf(out_json, (size_t)out_cap, "{\"hits\":[%s],\"denied\":[%s]}", hits_buf, denied_buf);

    free(pats); free(chunk); free(lower); free(hits_buf); free(denied_buf);
    return hit_count;
}

// --------------------------------------------------------------------------
// 4. Module Integrity (Export Prologue Hook + Reflective PE Detector)
// --------------------------------------------------------------------------
static DWORD rva_to_raw(IMAGE_NT_HEADERS* nt, WORD numSec, DWORD rva) {
    IMAGE_SECTION_HEADER* sec = (IMAGE_SECTION_HEADER*)((BYTE*)&nt->OptionalHeader + nt->FileHeader.SizeOfOptionalHeader);
    for (WORD i = 0; i < numSec; ++i) {
        DWORD va = sec[i].VirtualAddress;
        DWORD sz = sec[i].Misc.VirtualSize ? sec[i].Misc.VirtualSize : sec[i].SizeOfRawData;
        if (rva >= va && rva < va + sz) {
            return sec[i].PointerToRawData + (rva - va);
        }
    }
    return 0;
}

static int is_detour_opcode(const BYTE* b) {
    if (b[0] == 0xE9 || b[0] == 0xEB) return 1;                 // jmp rel32 / rel8
    if (b[0] == 0xFF && b[1] == 0x25) return 1;                 // jmp [rip+disp32]
    if ((b[0] == 0x48 || b[0] == 0x49) && b[1] == 0xB8) return 1; // mov rax/r8, imm64
    if (b[0] == 0x68 && b[5] == 0xC3) return 1;                 // push imm32; ret
    return 0;
}

static int find_bytes_ci(const BYTE* hay, size_t hlen, const char* needle, size_t nlen) {
    if (!hay || !needle || nlen == 0 || hlen < nlen) return 0;
    for (size_t i = 0; i + nlen <= hlen; ++i) {
        size_t j = 0;
        for (; j < nlen; ++j) {
            if (hay[i + j] != (BYTE)needle[j]) break;
        }
        if (j == nlen) return 1;
    }
    return 0;
}

DE_EXPORT int de_check_module_integrity(
    const unsigned int* target_pids,
    int target_count,
    char* out_json,
    int out_cap
) {
    if (!target_pids || target_count <= 0 || !out_json || out_cap < 8) return -1;
    out_json[0] = '[';
    out_json[1] = ']';
    out_json[2] = '\0';

    int pos = 1;
    int emitted = 0;
    const wchar_t* CRITICAL_DLLS[] = { L"ntdll.dll", L"kernel32.dll", L"kernelbase.dll", L"user32.dll", L"ws2_32.dll" };

    for (int t = 0; t < target_count && emitted < 64; ++t) {
        DWORD pid = (DWORD)target_pids[t];
        HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
        if (!hProc) continue;

        HMODULE mods[512];
        DWORD cbNeeded = 0;
        DWORD modCount = 0;
        if (EnumProcessModulesEx(hProc, mods, sizeof(mods), &cbNeeded, LIST_MODULES_ALL)) {
            modCount = cbNeeded / sizeof(HMODULE);
            if (modCount > 512) modCount = 512;
        }

        // A. Scan executable MEM_PRIVATE (reflective / erased-header PE) & unlinked/modified MEM_IMAGE
        MEMORY_BASIC_INFORMATION mbi;
        BYTE* addr = NULL;
        PVOID lastFlaggedAlloc = NULL;
        while (VirtualQueryEx(hProc, addr, &mbi, sizeof(mbi)) == sizeof(mbi) && emitted < 64) {
            BYTE* next = (BYTE*)mbi.BaseAddress + mbi.RegionSize;
            int isExec = (mbi.State == MEM_COMMIT) &&
                         !(mbi.Protect & PAGE_GUARD) &&
                         !(mbi.Protect & PAGE_NOACCESS) &&
                         (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY));
            if (isExec && mbi.Type == MEM_PRIVATE && mbi.RegionSize >= 4096) {
                BYTE hdr[8192] = {0};
                SIZE_T toRead = mbi.RegionSize < sizeof(hdr) ? mbi.RegionSize : sizeof(hdr);
                SIZE_T got = 0;
                if (ReadProcessMemory(hProc, mbi.BaseAddress, hdr, toRead, &got) && got >= 256) {
                    int is_pe_hdr = 0;
                    if (hdr[0] == 'M' && hdr[1] == 'Z') {
                        DWORD e_lfanew = *(DWORD*)(hdr + 0x3C);
                        if (e_lfanew >= 0x40 && e_lfanew + 4 <= got &&
                            memcmp(hdr + e_lfanew, "PE\0\0", 4) == 0) {
                            is_pe_hdr = 1;
                            char item[512];
                            int n = snprintf(
                                item, sizeof(item),
                                "%s{\"pid\":%lu,\"module\":\"MEM_PRIVATE\",\"kind\":\"reflective_pe\",\"detail\":\"MZ/PE header inside MEM_PRIVATE executable region\",\"addr\":\"0x%p\"}",
                                (emitted > 0 ? "," : ""), (unsigned long)pid, mbi.BaseAddress
                            );
                            if (n > 0 && pos + n + 4 < out_cap) {
                                memcpy(out_json + pos, item, (size_t)n);
                                pos += n;
                                emitted++;
                                lastFlaggedAlloc = mbi.AllocationBase;
                            }
                        }
                    }
                    if (!is_pe_hdr && mbi.RegionSize >= 16384 && mbi.AllocationBase != lastFlaggedAlloc) {
                        int zeroes = 1;
                        for (int z = 0; z < 32; ++z) {
                            if (hdr[z] != 0) { zeroes = 0; break; }
                        }
                        int has_sec_stub =
                            find_bytes_ci(hdr, got, "This program cannot be run in DOS mode", 38) ||
                            (zeroes && (
                                find_bytes_ci(hdr, got, ".text\0\0\0", 8) ||
                                find_bytes_ci(hdr, got, ".rdata\0\0", 8) ||
                                find_bytes_ci(hdr, got, ".reloc\0\0", 8)
                            ));
                        if (has_sec_stub) {
                            lastFlaggedAlloc = mbi.AllocationBase;
                            char item[512];
                            int n = snprintf(
                                item, sizeof(item),
                                "%s{\"pid\":%lu,\"module\":\"MEM_PRIVATE\",\"kind\":\"erased_pe_header\",\"detail\":\"PE section/DOS stub inside MEM_PRIVATE region with erased header (manual map)\",\"addr\":\"0x%p\"}",
                                (emitted > 0 ? "," : ""), (unsigned long)pid, mbi.BaseAddress
                            );
                            if (n > 0 && pos + n + 4 < out_cap) {
                                memcpy(out_json + pos, item, (size_t)n);
                                pos += n;
                                emitted++;
                            }
                        }
                    }
                }
            } else if (isExec && mbi.Type == MEM_IMAGE && mbi.RegionSize >= 4096 && mbi.AllocationBase != lastFlaggedAlloc) {
                int inLdr = 0;
                for (DWORD mi = 0; mi < modCount; ++mi) {
                    if ((PVOID)mods[mi] == mbi.AllocationBase) { inLdr = 1; break; }
                }
                if (modCount > 0 && !inLdr && mbi.BaseAddress == mbi.AllocationBase) {
                    BYTE hdr[512] = {0};
                    SIZE_T got = 0;
                    if (ReadProcessMemory(hProc, mbi.BaseAddress, hdr, sizeof(hdr), &got) && got >= 256 &&
                        hdr[0] == 'M' && hdr[1] == 'Z') {
                        DWORD e_lfanew = *(DWORD*)(hdr + 0x3C);
                        if (e_lfanew >= 0x40 && e_lfanew + 4 <= got &&
                            memcmp(hdr + e_lfanew, "PE\0\0", 4) == 0) {
                            lastFlaggedAlloc = mbi.AllocationBase;
                            char item[512];
                            int n = snprintf(
                                item, sizeof(item),
                                "%s{\"pid\":%lu,\"module\":\"MEM_IMAGE(unlinked)\",\"kind\":\"unlinked_mem_image\",\"detail\":\"Mapped PE image hidden from PEB EnumProcessModulesEx list\",\"addr\":\"0x%p\"}",
                                (emitted > 0 ? "," : ""), (unsigned long)pid, mbi.BaseAddress
                            );
                            if (n > 0 && pos + n + 4 < out_cap) {
                                memcpy(out_json + pos, item, (size_t)n);
                                pos += n;
                                emitted++;
                            }
                        }
                    }
                }
            }
            if (next <= addr) break;
            addr = next;
        }

        // B. Compare critical DLL exported function prologues (RAM vs Disk)
        if (modCount > 0) {
            for (DWORD mi = 0; mi < modCount && emitted < 64; ++mi) {
                wchar_t wmod[MAX_PATH] = {0};
                if (!GetModuleFileNameExW(hProc, mods[mi], wmod, MAX_PATH)) continue;
                const wchar_t* base = wcsrchr(wmod, L'\\');
                base = base ? (base + 1) : wmod;

                int isCrit = 0;
                for (int c = 0; c < 5; ++c) {
                    if (_wcsicmp(base, CRITICAL_DLLS[c]) == 0) { isCrit = 1; break; }
                }
                if (!isCrit) continue;

                HANDLE hFile = CreateFileW(wmod, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
                if (hFile == INVALID_HANDLE_VALUE) continue;
                LARGE_INTEGER fsz;
                if (!GetFileSizeEx(hFile, &fsz) || fsz.QuadPart < 4096 || fsz.QuadPart > 32 * 1024 * 1024) {
                    CloseHandle(hFile); continue;
                }
                BYTE* disk = (BYTE*)malloc((size_t)fsz.QuadPart);
                DWORD fRead = 0;
                if (!disk || !ReadFile(hFile, disk, (DWORD)fsz.QuadPart, &fRead, NULL)) {
                    free(disk); CloseHandle(hFile); continue;
                }
                CloseHandle(hFile);

                IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)disk;
                if (dos->e_magic != IMAGE_DOS_SIGNATURE || (DWORD)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS32) > fRead) {
                    free(disk); continue;
                }
                IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)(disk + dos->e_lfanew);
                if (nt->Signature != IMAGE_NT_SIGNATURE) { free(disk); continue; }
                WORD magic = nt->OptionalHeader.Magic;
                IMAGE_DATA_DIRECTORY expDir = {0, 0};
                if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC && (DWORD)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) <= fRead) {
                    expDir = ((IMAGE_NT_HEADERS64*)nt)->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
                } else if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
                    expDir = ((IMAGE_NT_HEADERS32*)nt)->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
                } else {
                    free(disk); continue;
                }
                WORD nSec = nt->FileHeader.NumberOfSections;
                if (!expDir.VirtualAddress || !expDir.Size) { free(disk); continue; }
                DWORD expRaw = rva_to_raw(nt, nSec, expDir.VirtualAddress);
                if (!expRaw || expRaw + sizeof(IMAGE_EXPORT_DIRECTORY) > fRead) { free(disk); continue; }

                IMAGE_EXPORT_DIRECTORY* exp = (IMAGE_EXPORT_DIRECTORY*)(disk + expRaw);
                DWORD funcsRaw = rva_to_raw(nt, nSec, exp->AddressOfFunctions);
                DWORD namesRaw = rva_to_raw(nt, nSec, exp->AddressOfNames);
                DWORD ordsRaw = rva_to_raw(nt, nSec, exp->AddressOfNameOrdinals);
                if (!funcsRaw || !namesRaw || !ordsRaw) { free(disk); continue; }

                DWORD* funcs = (DWORD*)(disk + funcsRaw);
                DWORD* names = (DWORD*)(disk + namesRaw);
                WORD* ords = (WORD*)(disk + ordsRaw);

                DWORD nCheck = exp->NumberOfNames < 600 ? exp->NumberOfNames : 600;
                int hookedInMod = 0;
                for (DWORD ei = 0; ei < nCheck && hookedInMod < 6 && emitted < 64; ++ei) {
                    if (namesRaw + (ei + 1) * sizeof(DWORD) > fRead || ordsRaw + (ei + 1) * sizeof(WORD) > fRead) break;
                    WORD ord = ords[ei];
                    if (ord >= exp->NumberOfFunctions || funcsRaw + (ord + 1) * sizeof(DWORD) > fRead) continue;
                    DWORD fnRva = funcs[ord];
                    if (fnRva >= expDir.VirtualAddress && fnRva < expDir.VirtualAddress + expDir.Size) continue; // forwarder
                    DWORD fnRaw = rva_to_raw(nt, nSec, fnRva);
                    if (!fnRaw || fnRaw + 16 > fRead) continue;

                    BYTE memBytes[16] = {0};
                    SIZE_T got = 0;
                    if (!ReadProcessMemory(hProc, (BYTE*)mods[mi] + fnRva, memBytes, 16, &got) || got < 12) continue;

                    const BYTE* diskBytes = disk + fnRaw;
                    if (memcmp(diskBytes, memBytes, 8) != 0 &&
                        is_detour_opcode(memBytes) && !is_detour_opcode(diskBytes)) {
                        DWORD fnNameRaw = rva_to_raw(nt, nSec, names[ei]);
                        const char* fnName = (fnNameRaw && fnNameRaw < fRead) ? (const char*)(disk + fnNameRaw) : "unknown";
                        char escMod[300] = {0}, escFn[160] = {0};
                        char u8Mod[300] = {0};
                        wide_to_utf8(base, u8Mod, sizeof(u8Mod));
                        json_escape(u8Mod, escMod, sizeof(escMod));
                        json_escape(fnName, escFn, sizeof(escFn));

                        char item[768];
                        int n = snprintf(
                            item, sizeof(item),
                            "%s{\"pid\":%lu,\"module\":\"%s\",\"kind\":\"inline_hook\",\"detail\":\"Export %s patched with detour opcode (%02X %02X vs disk %02X %02X)\",\"addr\":\"0x%p\"}",
                            (emitted > 0 ? "," : ""), (unsigned long)pid, escMod, escFn,
                            memBytes[0], memBytes[1], diskBytes[0], diskBytes[1],
                            (void*)((BYTE*)mods[mi] + fnRva)
                        );
                        if (n > 0 && pos + n + 4 < out_cap) {
                            memcpy(out_json + pos, item, (size_t)n);
                            pos += n;
                            emitted++;
                            hookedInMod++;
                        }
                    }
                }
                free(disk);
            }
        }
        CloseHandle(hProc);
    }
    out_json[pos++] = ']';
    out_json[pos] = '\0';
    return emitted;
}

// --------------------------------------------------------------------------
// 5. NTFS Alternate Data Streams & MFT $SI vs $FN Timestomping Check
// --------------------------------------------------------------------------
DE_EXPORT int de_inspect_file_ntfs(
    const wchar_t* file_path,
    char* out_json,
    int out_cap
) {
    if (!file_path || !file_path[0] || !out_json || out_cap < 32) return -1;

    char streams_buf[2048] = {0};
    int spos = 0;
    int s_count = 0;
    WIN32_FIND_STREAM_DATA fsd;
    HANDLE hFind = FindFirstStreamW(file_path, FindStreamInfoStandard, &fsd, 0);
    if (hFind != INVALID_HANDLE_VALUE) {
        do {
            if (_wcsicmp(fsd.cStreamName, L"::$DATA") == 0) continue;
            char u8[300] = {0}, esc[300] = {0};
            wide_to_utf8(fsd.cStreamName, u8, sizeof(u8));
            json_escape(u8, esc, sizeof(esc));
            char one[360];
            int n = snprintf(one, sizeof(one), "%s\"%s\"", s_count > 0 ? "," : "", esc);
            if (n > 0 && spos + n < 1900) {
                memcpy(streams_buf + spos, one, (size_t)n);
                spos += n;
                s_count++;
            }
        } while (FindNextStreamW(hFind, &fsd));
        FindClose(hFind);
    }

    int timestomped = 0;
    ULONGLONG si_create = 0, fn_create = 0;

    if (wcslen(file_path) >= 2 && file_path[1] == L':') {
        HANDLE hF = CreateFileW(file_path, FILE_READ_ATTRIBUTES,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, 0, NULL);
        if (hF != INVALID_HANDLE_VALUE) {
            BY_HANDLE_FILE_INFORMATION bhfi;
            if (GetFileInformationByHandle(hF, &bhfi)) {
                ULONGLONG frn = (((ULONGLONG)bhfi.nFileIndexHigh << 32) | bhfi.nFileIndexLow) & 0x0000FFFFFFFFFFFFULL;
                wchar_t volPath[16];
                swprintf(volPath, 16, L"\\\\.\\%wc:", (wchar_t)towupper(file_path[0]));
                HANDLE hVol = CreateFileW(volPath, GENERIC_READ,
                                          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                          NULL, OPEN_EXISTING, 0, NULL);
                if (hVol != INVALID_HANDLE_VALUE) {
                    NTFS_FILE_RECORD_INPUT_BUFFER inBuf;
                    inBuf.FileReferenceNumber.QuadPart = (LONGLONG)frn;
                    BYTE outBuf[4096] = {0};
                    DWORD ret = 0;
                    if (DeviceIoControl(hVol, FSCTL_GET_NTFS_FILE_RECORD, &inBuf, sizeof(inBuf),
                                        outBuf, sizeof(outBuf), &ret, NULL) && ret > 64) {
                        NTFS_FILE_RECORD_OUTPUT_BUFFER* recOut = (NTFS_FILE_RECORD_OUTPUT_BUFFER*)outBuf;
                        BYTE* rec = recOut->FileRecordBuffer;
                        DWORD recLen = recOut->FileRecordLength;
                        if (recLen >= 48 && recLen <= sizeof(outBuf) - sizeof(NTFS_FILE_RECORD_OUTPUT_BUFFER) + 1 &&
                            memcmp(rec, "FILE", 4) == 0) {
                            USHORT off = *(USHORT*)(rec + 0x14);
                            while (off >= 42 && off + 24 <= recLen) {
                                ULONG atype = *(ULONG*)(rec + off);
                                if (atype == 0xFFFFFFFF) break;
                                ULONG alen = *(ULONG*)(rec + off + 4);
                                if (alen < 24 || off + alen > recLen) break;
                                BYTE nonRes = rec[off + 8];
                                if (nonRes == 0) {
                                    USHORT valOff = *(USHORT*)(rec + off + 0x14);
                                    if (atype == 0x10 && off + valOff + 16 <= recLen) {
                                        si_create = *(ULONGLONG*)(rec + off + valOff);
                                    } else if (atype == 0x30 && off + valOff + 24 <= recLen) {
                                        ULONGLONG cand = *(ULONGLONG*)(rec + off + valOff + 8);
                                        if (fn_create == 0 || cand < fn_create) fn_create = cand;
                                    }
                                }
                                off = (USHORT)(off + alen);
                            }
                            // 1 day = 864000000000 (100ns ticks). Flag if $SI predates $FN by > 1 hour
                            const ULONGLONG ONE_HOUR_TICKS = 36000000000ULL;
                            if (si_create > 0 && fn_create > si_create && (fn_create - si_create) > ONE_HOUR_TICKS) {
                                timestomped = 1;
                            }
                        }
                    }
                    CloseHandle(hVol);
                }
            }
            CloseHandle(hF);
        }
    }

    snprintf(
        out_json, (size_t)out_cap,
        "{\"streams\":[%s],\"timestomped\":%s,\"si_create_ft\":%llu,\"fn_create_ft\":%llu}",
        streams_buf,
        timestomped ? "true" : "false",
        (unsigned long long)si_create,
        (unsigned long long)fn_create
    );
    return 0;
}

// --------------------------------------------------------------------------
// 6. Active ETW Session Query & Opt-In Bounded Real-Time Consumer
// --------------------------------------------------------------------------
DE_EXPORT int de_query_active_etw(char* out_json, int out_cap) {
    if (!out_json || out_cap < 8) return -1;
    out_json[0] = '[';
    out_json[1] = ']';
    out_json[2] = '\0';

    const ULONG MAX_SESS = 64;
    const size_t PROP_SZ = sizeof(EVENT_TRACE_PROPERTIES) + 2 * MAX_PATH * sizeof(wchar_t);
    PEVENT_TRACE_PROPERTIES props[64];
    for (ULONG i = 0; i < MAX_SESS; ++i) {
        props[i] = (PEVENT_TRACE_PROPERTIES)calloc(1, PROP_SZ);
        if (!props[i]) {
            for (ULONG j = 0; j < i; ++j) free(props[j]);
            return -2;
        }
        props[i]->Wnode.BufferSize = (ULONG)PROP_SZ;
        props[i]->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        props[i]->LogFileNameOffset = sizeof(EVENT_TRACE_PROPERTIES) + MAX_PATH * sizeof(wchar_t);
    }

    ULONG sessCount = 0;
    ULONG st = QueryAllTracesW(props, MAX_SESS, &sessCount);
    int pos = 1;
    int emitted = 0;
    if (st == ERROR_SUCCESS || st == ERROR_MORE_DATA) {
        if (sessCount > MAX_SESS) sessCount = MAX_SESS;
        for (ULONG i = 0; i < sessCount; ++i) {
            wchar_t* wname = (wchar_t*)((BYTE*)props[i] + props[i]->LoggerNameOffset);
            char u8[300] = {0}, esc[300] = {0};
            wide_to_utf8(wname, u8, sizeof(u8));
            json_escape(u8, esc, sizeof(esc));
            char item[400];
            int n = snprintf(item, sizeof(item), "%s\"%s\"", emitted > 0 ? "," : "", esc);
            if (n > 0 && pos + n + 4 < out_cap) {
                memcpy(out_json + pos, item, (size_t)n);
                pos += n;
                emitted++;
            }
        }
    }
    out_json[pos++] = ']';
    out_json[pos] = '\0';
    for (ULONG i = 0; i < MAX_SESS; ++i) free(props[i]);
    return emitted;
}

typedef struct _DE_ETW_CAPTURE_CTX {
    char* buf;
    int pos;
    int cap;
    int count;
    TRACEHANDLE hTrace;
} DE_ETW_CAPTURE_CTX;

static DE_ETW_CAPTURE_CTX* g_etw_ctx = NULL;

static VOID WINAPI de_etw_record_cb(PEVENT_RECORD rec) {
    DE_ETW_CAPTURE_CTX* ctx = g_etw_ctx;
    if (!ctx || !rec || ctx->count >= 80) return;

    char token[256] = {0};
    int tpos = 0;
    const BYTE* ud = (const BYTE*)rec->UserData;
    ULONG ulen = rec->UserDataLength;
    // Extract first meaningful printable token >= 5 chars (UTF-16LE or ASCII)
    if (ud && ulen >= 8) {
        for (ULONG i = 0; i + 8 < ulen && tpos == 0; ++i) {
            if (ud[i] >= 0x20 && ud[i] < 0x7f && ud[i + 1] == 0) {
                ULONG k = i;
                while (k + 1 < ulen && ud[k] >= 0x20 && ud[k] < 0x7f && ud[k + 1] == 0 && tpos < 220) {
                    token[tpos++] = (char)ud[k];
                    k += 2;
                }
                if (tpos < 5) tpos = 0;
                token[tpos] = '\0';
            }
        }
        if (tpos == 0) {
            for (ULONG i = 0; i + 5 < ulen && tpos == 0; ++i) {
                if (ud[i] >= 0x20 && ud[i] < 0x7f) {
                    ULONG k = i;
                    while (k < ulen && ud[k] >= 0x20 && ud[k] < 0x7f && tpos < 220) {
                        token[tpos++] = (char)ud[k++];
                    }
                    if (tpos < 5) tpos = 0;
                    token[tpos] = '\0';
                }
            }
        }
    }

    char escTok[320] = {0};
    json_escape(token, escTok, sizeof(escTok));
    const GUID* g = &rec->EventHeader.ProviderId;
    char item[512];
    int n = snprintf(
        item, sizeof(item),
        "%s{\"pid\":%lu,\"event_id\":%u,\"provider\":\"%08lX-%04X\",\"token\":\"%s\"}",
        ctx->count > 0 ? "," : "",
        (unsigned long)rec->EventHeader.ProcessId,
        (unsigned int)rec->EventHeader.EventDescriptor.Id,
        (unsigned long)g->Data1, (unsigned int)g->Data2,
        escTok
    );
    if (n > 0 && ctx->pos + n + 8 < ctx->cap) {
        memcpy(ctx->buf + ctx->pos, item, (size_t)n);
        ctx->pos += n;
        ctx->count++;
    }
}

static DWORD WINAPI de_etw_process_thread(LPVOID param) {
    TRACEHANDLE* ph = (TRACEHANDLE*)param;
    ProcessTrace(ph, 1, NULL, NULL);
    return 0;
}

DE_EXPORT int de_capture_etw_burst(int duration_ms, char* out_json, int out_cap) {
    if (!out_json || out_cap < 16) return -1;
    out_json[0] = '[';
    out_json[1] = ']';
    out_json[2] = '\0';
    if (duration_ms < 200) duration_ms = 200;
    if (duration_ms > 5000) duration_ms = 5000;

    static const GUID GUID_KERNEL_PROCESS = { 0x22FB2CD6, 0x0E7B, 0x422B, {0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16} };
    static const GUID GUID_DNS_CLIENT     = { 0x1C95126E, 0x7EEA, 0x49A9, {0xA3, 0xFE, 0xA3, 0x78, 0xB0, 0x3D, 0xDB, 0x4D} };

    wchar_t sessName[64];
    swprintf(sessName, 64, L"DevilsEyeLive_%lu", (unsigned long)GetCurrentProcessId());

    const size_t PROP_SZ = sizeof(EVENT_TRACE_PROPERTIES) + 128 * sizeof(wchar_t);
    PEVENT_TRACE_PROPERTIES props = (PEVENT_TRACE_PROPERTIES)calloc(1, PROP_SZ);
    if (!props) return -2;
    props->Wnode.BufferSize = (ULONG)PROP_SZ;
    props->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    props->Wnode.ClientContext = 1;
    props->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    props->MaximumBuffers = 16;
    props->BufferSize = 64;
    props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);

    TRACEHANDLE hSession = 0;
    // Ensure clean state if stale trace exists from same PID
    ControlTraceW(0, sessName, props, EVENT_TRACE_CONTROL_STOP);
    memset(props, 0, PROP_SZ);
    props->Wnode.BufferSize = (ULONG)PROP_SZ;
    props->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    props->Wnode.ClientContext = 1;
    props->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    props->MaximumBuffers = 16;
    props->BufferSize = 64;
    props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);

    ULONG st = StartTraceW(&hSession, sessName, props);
    if (st != ERROR_SUCCESS) {
        free(props);
        return -3;
    }

    EnableTraceEx2(hSession, &GUID_KERNEL_PROCESS, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_INFORMATION, 0x10, 0, 0, NULL);
    EnableTraceEx2(hSession, &GUID_DNS_CLIENT,     EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_INFORMATION, 0x0,  0, 0, NULL);

    DE_ETW_CAPTURE_CTX ctx;
    ctx.buf = out_json;
    ctx.pos = 1;
    ctx.cap = out_cap;
    ctx.count = 0;
    g_etw_ctx = &ctx;

    EVENT_TRACE_LOGFILEW lf;
    memset(&lf, 0, sizeof(lf));
    lf.LoggerName = sessName;
    lf.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    lf.EventRecordCallback = de_etw_record_cb;

    TRACEHANDLE hOpen = OpenTraceW(&lf);
    HANDLE hThread = NULL;
    if (hOpen != INVALID_PROCESSTRACE_HANDLE) {
        hThread = CreateThread(NULL, 0, de_etw_process_thread, &hOpen, 0, NULL);
        Sleep((DWORD)duration_ms);
    }

    ControlTraceW(hSession, sessName, props, EVENT_TRACE_CONTROL_STOP);
    if (hOpen != INVALID_PROCESSTRACE_HANDLE) CloseTrace(hOpen);
    if (hThread) {
        WaitForSingleObject(hThread, 1500);
        CloseHandle(hThread);
    }
    g_etw_ctx = NULL;
    out_json[ctx.pos++] = ']';
    out_json[ctx.pos] = '\0';
    free(props);
    return ctx.count;
}

// --------------------------------------------------------------------------
// 7. Fast In-Process Module Enumeration (replaces 50x PowerShell spawns)
// --------------------------------------------------------------------------
DE_EXPORT int de_enum_process_modules(
    const unsigned int* pids,
    int pid_count,
    char* out_json,
    int out_cap
) {
    if (!pids || pid_count <= 0 || !out_json || out_cap < 16) return -1;
    out_json[0] = '[';
    out_json[1] = ']';
    out_json[2] = '\0';

    int pos = 1;
    int emitted = 0;

    for (int p = 0; p < pid_count; ++p) {
        DWORD pid = (DWORD)pids[p];
        if (pid <= 4) continue;
        HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
        if (!hProc) continue;

        HMODULE mods[512];
        DWORD needed = 0;
        if (EnumProcessModulesEx(hProc, mods, sizeof(mods), &needed, LIST_MODULES_ALL)) {
            DWORD count = needed / sizeof(HMODULE);
            if (count > 512) count = 512;
            for (DWORD i = 0; i < count; ++i) {
                wchar_t wpath[MAX_PATH] = {0};
                if (!GetModuleFileNameExW(hProc, mods[i], wpath, MAX_PATH)) continue;
                MODULEINFO mi;
                memset(&mi, 0, sizeof(mi));
                GetModuleInformation(hProc, mods[i], &mi, sizeof(mi));

                const wchar_t* wname = wcsrchr(wpath, L'\\');
                wname = wname ? (wname + 1) : wpath;

                char uPath[MAX_PATH * 3] = {0}, escPath[MAX_PATH * 3] = {0};
                char uName[260] = {0}, escName[260] = {0};
                wide_to_utf8(wpath, uPath, sizeof(uPath));
                wide_to_utf8(wname, uName, sizeof(uName));
                json_escape(uPath, escPath, sizeof(escPath));
                json_escape(uName, escName, sizeof(escName));

                char item[1400];
                int n = snprintf(
                    item, sizeof(item),
                    "%s{\"pid\":%lu,\"module_path\":\"%s\",\"name\":\"%s\",\"base\":\"0x%p\",\"size\":%lu}",
                    emitted > 0 ? "," : "",
                    (unsigned long)pid,
                    escPath,
                    escName,
                    mi.lpBaseOfDll,
                    (unsigned long)mi.SizeOfImage
                );
                if (n > 0 && pos + n + 4 < out_cap) {
                    memcpy(out_json + pos, item, (size_t)n);
                    pos += n;
                    emitted++;
                }
            }
        }
        CloseHandle(hProc);
    }
    out_json[pos++] = ']';
    out_json[pos] = '\0';
    return emitted;
}

// --------------------------------------------------------------------------
// 8. Native WinVerifyTrust + Catalog Signature Verifier (zero PowerShell)
// --------------------------------------------------------------------------
static void extract_signer_from_state(HANDLE hWVTStateData, char* out_pub, int cap) {
    if (!hWVTStateData || cap <= 0) return;
    out_pub[0] = '\0';
    CRYPT_PROVIDER_DATA* pProvData = WTHelperProvDataFromStateData(hWVTStateData);
    if (!pProvData) return;
    CRYPT_PROVIDER_SGNR* pSgnr = WTHelperGetProvSignerFromChain(pProvData, 0, FALSE, 0);
    if (!pSgnr || !pSgnr->pasCertChain || pSgnr->csCertChain == 0 || !pSgnr->pasCertChain[0].pCert) return;
    wchar_t wpub[256] = {0};
    CertGetNameStringW(pSgnr->pasCertChain[0].pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, wpub, 256);
    wide_to_utf8(wpub, out_pub, cap);
}

static const char* trust_status_name(LONG st) {
    if (st == ERROR_SUCCESS) return "Valid";
    if (st == (LONG)TRUST_E_BAD_DIGEST) return "HashMismatch";
    if (st == (LONG)CERT_E_REVOKED) return "Revoked";
    if (st == (LONG)TRUST_E_EXPLICIT_DISTRUST || st == (LONG)CERT_E_UNTRUSTEDROOT ||
        st == (LONG)TRUST_E_SUBJECT_NOT_TRUSTED || st == (LONG)CERT_E_CHAINING) {
        return "NotTrusted";
    }
    if (st == (LONG)TRUST_E_NOSIGNATURE || st == (LONG)TRUST_E_SUBJECT_FORM_UNKNOWN ||
        st == (LONG)TRUST_E_PROVIDER_UNKNOWN) {
        return "NotSigned";
    }
    return "UnknownError";
}

static bool pe_has_embedded_sig(const wchar_t* wpath) {
    HANDLE hf = CreateFileW(wpath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return true;
    BYTE hdr[4096];
    DWORD got = 0;
    BOOL ok = ReadFile(hf, hdr, sizeof(hdr), &got, NULL);
    CloseHandle(hf);
    if (!ok || got < 64) return true;
    // Non-PE files (e.g. .ps1/.msi) can carry SIP Authenticode signatures.
    if (hdr[0] != 'M' || hdr[1] != 'Z') return true;
    DWORD peOff = *(DWORD*)(hdr + 0x3C);
    if (peOff + 24 > got || hdr[peOff] != 'P' || hdr[peOff + 1] != 'E' ||
        hdr[peOff + 2] != 0 || hdr[peOff + 3] != 0) {
        return true;
    }
    WORD magic = *(WORD*)(hdr + peOff + 24);
    DWORD ddOff = peOff + 24 + (magic == 0x20B ? 112 : 96);
    if (ddOff + 5 * 8 > got) return true;
    DWORD secRva = *(DWORD*)(hdr + ddOff + 4 * 8);
    DWORD secSize = *(DWORD*)(hdr + ddOff + 4 * 8 + 4);
    return (secRva != 0 && secSize != 0);
}

static bool is_windows_system_or_driver_path(const wchar_t* wpath) {
    if (!wpath) return false;
    wchar_t low[MAX_PATH * 2];
    size_t i = 0;
    for (; wpath[i] && i + 1 < MAX_PATH * 2; ++i) {
        low[i] = towlower(wpath[i]);
    }
    low[i] = L'\0';
    return (wcsstr(low, L"\\windows\\") != NULL ||
            wcsstr(low, L"\\windowsapps\\") != NULL ||
            (i >= 4 && wcscmp(low + i - 4, L".sys") == 0));
}

typedef BOOL (WINAPI *PFN_CryptCATAdminAcquireContext2)(
    HCATADMIN* phCatAdmin,
    const GUID* pgSubsystem,
    PCWSTR pwszHashAlgorithm,
    PCCERT_STRONG_SIGN_PARA pStrongHashPolicy,
    DWORD dwFlags
);
typedef BOOL (WINAPI *PFN_CryptCATAdminCalcHashFromFileHandle2)(
    HCATADMIN hCatAdmin,
    HANDLE hFile,
    DWORD* pcbHash,
    BYTE* pbHash,
    DWORD dwFlags
);

static const GUID DE_DRIVER_ACTION_VERIFY = {
    0xf750e6c3, 0x38ee, 0x11d1, {0x85, 0xe5, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee}
};

DE_EXPORT int de_verify_signatures(
    const wchar_t* paths_nl,
    char* out_json,
    int out_cap
) {
    if (!paths_nl || !out_json || out_cap < 16) return -1;
    out_json[0] = '[';
    out_json[1] = ']';
    out_json[2] = '\0';

    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    HMODULE hWintrust = GetModuleHandleW(L"wintrust.dll");
    if (!hWintrust) hWintrust = LoadLibraryW(L"wintrust.dll");
    PFN_CryptCATAdminAcquireContext2 pfnAcquire2 = hWintrust
        ? (PFN_CryptCATAdminAcquireContext2)GetProcAddress(hWintrust, "CryptCATAdminAcquireContext2")
        : NULL;
    PFN_CryptCATAdminCalcHashFromFileHandle2 pfnCalcHash2 = hWintrust
        ? (PFN_CryptCATAdminCalcHashFromFileHandle2)GetProcAddress(hWintrust, "CryptCATAdminCalcHashFromFileHandle2")
        : NULL;

    struct CatCtx { HCATADMIN handle; bool sha256; } cats[3] = {
        { NULL, true },
        { NULL, true },
        { NULL, false }
    };
    if (pfnAcquire2 && pfnCalcHash2) {
        pfnAcquire2(&cats[0].handle, &DE_DRIVER_ACTION_VERIFY, L"SHA256", NULL, 0);
        pfnAcquire2(&cats[1].handle, NULL, L"SHA256", NULL, 0);
    }
    CryptCATAdminAcquireContext(&cats[2].handle, NULL, 0);

    int pos = 1;
    int emitted = 0;
    const wchar_t* p = paths_nl;

    while (p && *p) {
        const wchar_t* nl = wcschr(p, L'\n');
        size_t len = nl ? (size_t)(nl - p) : wcslen(p);
        while (len > 0 && (p[len - 1] == L'\r' || p[len - 1] == L' ')) len--;

        if (len > 0 && len < MAX_PATH * 2) {
            wchar_t wpath[MAX_PATH * 2];
            memcpy(wpath, p, len * sizeof(wchar_t));
            wpath[len] = L'\0';

            const char* status = "FileMissing";
            char pub[300] = {0};

            DWORD attrs = GetFileAttributesW(wpath);
            if (attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_DIRECTORY)) {
                bool has_emb = pe_has_embedded_sig(wpath);
                LONG st = (LONG)TRUST_E_NOSIGNATURE;
                if (has_emb) {
                    WINTRUST_FILE_INFO fi;
                    memset(&fi, 0, sizeof(fi));
                    fi.cbStruct = sizeof(fi);
                    fi.pcwszFilePath = wpath;

                    WINTRUST_DATA wtd;
                    memset(&wtd, 0, sizeof(wtd));
                    wtd.cbStruct = sizeof(wtd);
                    wtd.dwUIChoice = WTD_UI_NONE;
                    wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
                    wtd.dwUnionChoice = WTD_CHOICE_FILE;
                    wtd.pFile = &fi;
                    wtd.dwStateAction = WTD_STATEACTION_VERIFY;
                    wtd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE | WTD_NO_IE4_CHAIN_FLAG;

                    st = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &wtd);
                    if (st == ERROR_SUCCESS) {
                        status = "Valid";
                        extract_signer_from_state(wtd.hWVTStateData, pub, sizeof(pub));
                    }
                    wtd.dwStateAction = WTD_STATEACTION_CLOSE;
                    WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &wtd);
                }

                if (st != ERROR_SUCCESS) {
                    status = trust_status_name(st);
                    // Probe Windows SHA-256 (driver + default subsystem) then legacy SHA-1 CatRoot catalogs
                    if (st == (LONG)TRUST_E_NOSIGNATURE && is_windows_system_or_driver_path(wpath)) {
                        HANDLE hFile = CreateFileW(wpath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
                        if (hFile != INVALID_HANDLE_VALUE) {
                            for (int ciIdx = 0; ciIdx < 3 && strcmp(status, "Valid") != 0; ++ciIdx) {
                                HCATADMIN hCatCur = cats[ciIdx].handle;
                                if (!hCatCur) continue;
                                BYTE hash[64];
                                DWORD hashLen = sizeof(hash);
                                LARGE_INTEGER zeroPos;
                                zeroPos.QuadPart = 0;
                                SetFilePointerEx(hFile, zeroPos, NULL, FILE_BEGIN);
                                BOOL hashed = cats[ciIdx].sha256
                                    ? pfnCalcHash2(hCatCur, hFile, &hashLen, hash, 0)
                                    : CryptCATAdminCalcHashFromFileHandle(hFile, &hashLen, hash, 0);
                                if (!hashed || hashLen == 0) continue;

                                HCATINFO hCat = CryptCATAdminEnumCatalogFromHash(hCatCur, hash, hashLen, 0, NULL);
                                if (hCat) {
                                    CATALOG_INFO ci;
                                    memset(&ci, 0, sizeof(ci));
                                    ci.cbStruct = sizeof(ci);
                                    if (CryptCATCatalogInfoFromContext(hCat, &ci, 0)) {
                                        wchar_t memberTag[160] = {0};
                                        for (DWORD hi = 0; hi < hashLen && hi * 2 + 2 < 160; ++hi) {
                                            swprintf(memberTag + hi * 2, 4, L"%02X", hash[hi]);
                                        }
                                        WINTRUST_CATALOG_INFO wci;
                                        memset(&wci, 0, sizeof(wci));
                                        wci.cbStruct = sizeof(wci);
                                        wci.pcwszCatalogFilePath = ci.wszCatalogFile;
                                        wci.pcwszMemberFilePath = wpath;
                                        wci.pcwszMemberTag = memberTag;
                                        wci.pbCalculatedFileHash = hash;
                                        wci.cbCalculatedFileHash = hashLen;
                                        wci.hCatAdmin = hCatCur;

                                        WINTRUST_DATA cwtd;
                                        memset(&cwtd, 0, sizeof(cwtd));
                                        cwtd.cbStruct = sizeof(cwtd);
                                        cwtd.dwUIChoice = WTD_UI_NONE;
                                        cwtd.fdwRevocationChecks = WTD_REVOKE_NONE;
                                        cwtd.dwUnionChoice = WTD_CHOICE_CATALOG;
                                        cwtd.pCatalog = &wci;
                                        cwtd.dwStateAction = WTD_STATEACTION_VERIFY;
                                        cwtd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE | WTD_NO_IE4_CHAIN_FLAG;

                                        LONG cst = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &cwtd);
                                        if (cst == ERROR_SUCCESS) {
                                            status = "Valid";
                                            extract_signer_from_state(cwtd.hWVTStateData, pub, sizeof(pub));
                                            if (!pub[0]) snprintf(pub, sizeof(pub), "Microsoft Windows");
                                        }
                                        cwtd.dwStateAction = WTD_STATEACTION_CLOSE;
                                        WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &action, &cwtd);
                                    }
                                    CryptCATAdminReleaseCatalogContext(hCatCur, hCat, 0);
                                }
                            }
                            CloseHandle(hFile);
                        }
                    }
                }
            }

            char uPath[MAX_PATH * 4] = {0}, escPath[MAX_PATH * 4] = {0}, escPub[400] = {0};
            wide_to_utf8(wpath, uPath, sizeof(uPath));
            json_escape(uPath, escPath, sizeof(escPath));
            json_escape(pub, escPub, sizeof(escPub));

            char item[2048];
            int n = snprintf(
                item, sizeof(item),
                "%s{\"path\":\"%s\",\"status\":\"%s\",\"publisher\":\"%s\"}",
                emitted > 0 ? "," : "",
                escPath, status, escPub
            );
            if (n > 0 && pos + n + 4 < out_cap) {
                memcpy(out_json + pos, item, (size_t)n);
                pos += n;
                emitted++;
            }
        }
        if (!nl) break;
        p = nl + 1;
    }

    for (int ciIdx = 0; ciIdx < 3; ++ciIdx) {
        if (cats[ciIdx].handle) CryptCATAdminReleaseContext(cats[ciIdx].handle, 0);
    }
    out_json[pos++] = ']';
    out_json[pos] = '\0';
    return emitted;
}
