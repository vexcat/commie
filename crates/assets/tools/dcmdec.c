// dcmdec: decode DCM-compressed WinSxS component manifests.
//
// A DCM manifest is "DCM\x01" followed by a PA30 delta whose source is a
// dictionary stored in wcp.dll as resource type 0x266, id 1.  We apply the
// delta with the image's own UpdateCompression.dll (or msdelta.dll).
// Built with mingw and run under Wine:
//
//   dcmdec.exe <wcp.dll> <UpdateCompression.dll> <in-dir> <out-dir>
//
// Every file in <in-dir> is written to <out-dir> under the same name, decoded
// if it is DCM and copied otherwise (left alone when decoding in place).  Prints "ok=N copied=N failed=N" and
// lists failures on stderr.
#include <windows.h>
#include <stdio.h>

typedef struct { const void *lpStart; SIZE_T uSize; BOOL Editable; } DELTA_INPUT;
typedef struct { void *lpStart; SIZE_T uSize; } DELTA_OUTPUT;
typedef BOOL (WINAPI *ApplyDeltaB_t)(ULONGLONG, DELTA_INPUT, DELTA_INPUT, DELTA_OUTPUT *);
typedef BOOL (WINAPI *DeltaFree_t)(void *);

static BYTE *read_all(const wchar_t *path, DWORD *len) {
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return NULL;
    DWORD n = GetFileSize(h, NULL), got = 0;
    BYTE *buf = (BYTE *)HeapAlloc(GetProcessHeap(), 0, n ? n : 1);
    if (!ReadFile(h, buf, n, &got, NULL) || got != n) { CloseHandle(h); HeapFree(GetProcessHeap(), 0, buf); return NULL; }
    CloseHandle(h);
    *len = n;
    return buf;
}

static BOOL write_all(const wchar_t *path, const void *data, SIZE_T len) {
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD put = 0;
    BOOL ok = WriteFile(h, data, (DWORD)len, &put, NULL) && put == len;
    CloseHandle(h);
    return ok;
}

int wmain(int argc, wchar_t **argv) {
    if (argc != 5) {
        fwprintf(stderr, L"usage: dcmdec <wcp.dll> <UpdateCompression.dll> <in-dir> <out-dir>\n");
        return 2;
    }
    HMODULE wcp = LoadLibraryExW(argv[1], NULL, LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);
    if (!wcp) { fwprintf(stderr, L"cannot load %ls (%lu)\n", argv[1], GetLastError()); return 1; }
    HRSRC rs = FindResourceW(wcp, MAKEINTRESOURCEW(1), MAKEINTRESOURCEW(0x266));
    if (!rs) { fwprintf(stderr, L"no 0x266/1 resource in %ls\n", argv[1]); return 1; }
    DELTA_INPUT dict = { LockResource(LoadResource(wcp, rs)), SizeofResource(wcp, rs), FALSE };

    HMODULE uc = LoadLibraryW(argv[2]);
    if (!uc) { fwprintf(stderr, L"cannot load %ls (%lu)\n", argv[2], GetLastError()); return 1; }
    ApplyDeltaB_t apply = (ApplyDeltaB_t)GetProcAddress(uc, "ApplyDeltaB");
    DeltaFree_t dfree = (DeltaFree_t)GetProcAddress(uc, "DeltaFree");
    if (!apply || !dfree) { fwprintf(stderr, L"missing ApplyDeltaB/DeltaFree\n"); return 1; }

    wchar_t pat[MAX_PATH * 2];
    swprintf(pat, MAX_PATH * 2, L"%ls\\*", argv[3]);
    WIN32_FIND_DATAW fd;
    HANDLE f = FindFirstFileW(pat, &fd);
    if (f == INVALID_HANDLE_VALUE) { fwprintf(stderr, L"cannot list %ls\n", argv[3]); return 1; }
    unsigned ok = 0, copied = 0, failed = 0;
    BOOL inplace = _wcsicmp(argv[3], argv[4]) == 0;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        wchar_t in[MAX_PATH * 2], out[MAX_PATH * 2];
        swprintf(in, MAX_PATH * 2, L"%ls\\%ls", argv[3], fd.cFileName);
        swprintf(out, MAX_PATH * 2, L"%ls\\%ls", argv[4], fd.cFileName);
        DWORD len = 0;
        BYTE *buf = read_all(in, &len);
        if (!buf) { fwprintf(stderr, L"read failed: %ls\n", fd.cFileName); failed++; continue; }
        if (len >= 4 && memcmp(buf, "DCM\x01", 4) == 0) {
            DELTA_INPUT delta = { buf + 4, len - 4, FALSE };
            DELTA_OUTPUT o = { 0 };
            if (apply(0, dict, delta, &o) && write_all(out, o.lpStart, o.uSize)) ok++;
            else { fwprintf(stderr, L"decode failed (%lu): %ls\n", GetLastError(), fd.cFileName); failed++; }
            if (o.lpStart) dfree(o.lpStart);
        } else if (inplace || write_all(out, buf, len)) {
            copied++;
        } else {
            fwprintf(stderr, L"write failed: %ls\n", fd.cFileName); failed++;
        }
        HeapFree(GetProcessHeap(), 0, buf);
    } while (FindNextFileW(f, &fd));
    FindClose(f);
    printf("ok=%u copied=%u failed=%u\n", ok, copied, failed);
    return failed ? 1 : 0;
}
