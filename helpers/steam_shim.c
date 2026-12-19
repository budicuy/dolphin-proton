/*
 * Minimal native Windows launcher shim (steam.exe) for Dolphin Proton.
 *
 * Some game anti-cheat modules (e.g. HoYoverse HoYoProtect / MHYPBase) check
 * that the game process was spawned by steam.exe on Linux/Proton. This tiny
 * standalone shim performs no Steam client IPC and simply spawns the target
 * executable with inherited handles/working directory, waits for exit, and
 * forwards its exit code.
 */
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

typedef struct {
    wchar_t *data;
    size_t len;
    size_t cap;
} WBuf;

static int wbuf_reserve(WBuf *b, size_t extra) {
    if (b->len + extra + 1 <= b->cap) return 1;
    size_t ncap = b->cap ? b->cap * 2 : 256;
    while (ncap < b->len + extra + 1) ncap *= 2;
    wchar_t *nd = (wchar_t *)realloc(b->data, ncap * sizeof(wchar_t));
    if (!nd) return 0;
    b->data = nd;
    b->cap = ncap;
    return 1;
}

static int wbuf_push_ch(WBuf *b, wchar_t c) {
    if (!wbuf_reserve(b, 1)) return 0;
    b->data[b->len++] = c;
    b->data[b->len] = L'\0';
    return 1;
}

static int wbuf_append_quoted(WBuf *b, const wchar_t *arg) {
    int needs_quotes = (*arg == L'\0');
    for (const wchar_t *p = arg; *p; ++p) {
        if (*p == L' ' || *p == L'\t' || *p == L'"') {
            needs_quotes = 1;
            break;
        }
    }

    if (!needs_quotes) {
        for (const wchar_t *p = arg; *p; ++p) {
            if (!wbuf_push_ch(b, *p)) return 0;
        }
        return 1;
    }

    if (!wbuf_push_ch(b, L'"')) return 0;
    size_t backslashes = 0;
    for (const wchar_t *p = arg; *p; ++p) {
        if (*p == L'\\') {
            ++backslashes;
        } else if (*p == L'"') {
            for (size_t i = 0; i < backslashes * 2 + 1; ++i) {
                if (!wbuf_push_ch(b, L'\\')) return 0;
            }
            if (!wbuf_push_ch(b, L'"')) return 0;
            backslashes = 0;
        } else {
            for (size_t i = 0; i < backslashes; ++i) {
                if (!wbuf_push_ch(b, L'\\')) return 0;
            }
            backslashes = 0;
            if (!wbuf_push_ch(b, *p)) return 0;
        }
    }
    for (size_t i = 0; i < backslashes * 2; ++i) {
        if (!wbuf_push_ch(b, L'\\')) return 0;
    }
    return wbuf_push_ch(b, L'"');
}

typedef WCHAR *(__cdecl *wine_get_dos_file_name_fn)(LPCSTR str);

static wchar_t *resolve_wine_dos_path(const wchar_t *arg) {
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    if (!k32) return NULL;
    FARPROC proc = GetProcAddress(k32, "wine_get_dos_file_name");
    if (!proc) return NULL;

    wine_get_dos_file_name_fn fn = NULL;
    memcpy(&fn, &proc, sizeof(fn));

    int utf8_len = WideCharToMultiByte(CP_UTF8, 0, arg, -1, NULL, 0, NULL, NULL);
    if (utf8_len <= 0) return NULL;
    char *utf8 = (char *)malloc((size_t)utf8_len);
    if (!utf8) return NULL;
    if (WideCharToMultiByte(CP_UTF8, 0, arg, -1, utf8, utf8_len, NULL, NULL) <= 0) {
        free(utf8);
        return NULL;
    }

    WCHAR *dos_path = fn(utf8);
    free(utf8);
    if (!dos_path) return NULL;

    size_t dos_len = wcslen(dos_path);
    wchar_t *out = (wchar_t *)malloc((dos_len + 1) * sizeof(wchar_t));
    if (!out) {
        HeapFree(GetProcessHeap(), 0, dos_path);
        return NULL;
    }
    memcpy(out, dos_path, (dos_len + 1) * sizeof(wchar_t));
    HeapFree(GetProcessHeap(), 0, dos_path);
    return out;
}

static wchar_t *convert_unix_path_if_needed(const wchar_t *arg) {
    if (arg[0] != L'/') return NULL;
    wchar_t *wine_path = resolve_wine_dos_path(arg);
    if (wine_path) return wine_path;
    size_t len = wcslen(arg);
    wchar_t *out = (wchar_t *)malloc((len + 3) * sizeof(wchar_t));
    if (!out) return NULL;
    out[0] = L'Z';
    out[1] = L':';
    for (size_t i = 0; i <= len; ++i) {
        out[i + 2] = (arg[i] == L'/') ? L'\\' : arg[i];
    }
    return out;
}

int wmain(int argc, wchar_t **argv) {
    if (argc < 2) {
        return 2;
    }

    WBuf cmd = {0};
    for (int i = 1; i < argc; ++i) {
        if (i > 1 && !wbuf_push_ch(&cmd, L' ')) {
            free(cmd.data);
            return 1;
        }
        wchar_t *converted = (i == 1) ? convert_unix_path_if_needed(argv[i]) : NULL;
        const wchar_t *piece = converted ? converted : argv[i];
        int ok = wbuf_append_quoted(&cmd, piece);
        free(converted);
        if (!ok) {
            free(cmd.data);
            return 1;
        }
    }

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    ZeroMemory(&pi, sizeof(pi));
    si.cb = sizeof(si);

    if (!CreateProcessW(NULL, cmd.data, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
        DWORD err = GetLastError();
        free(cmd.data);
        return (int)(err ? err : 1);
    }

    free(cmd.data);
    WaitForSingleObject(pi.hProcess, INFINITE);

    DWORD exit_code = 1;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)exit_code;
}
