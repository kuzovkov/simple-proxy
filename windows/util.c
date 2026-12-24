#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <shlobj.h>

int utf8_to_utf16(const char *src, wchar_t *dst, size_t dstChars) {
    if (!src || !dst || dstChars == 0) return -1;
    int n = MultiByteToWideChar(CP_UTF8, 0, src, -1, dst, (int)dstChars);
    if (n <= 0) {
        dst[0] = L'\0';
        return -1;
    }
    return 0;
}

int utf16_to_utf8(const wchar_t *src, char *dst, size_t dstBytes) {
    if (!src || !dst || dstBytes == 0) return -1;
    int n = WideCharToMultiByte(CP_UTF8, 0, src, -1, dst, (int)dstBytes, NULL, NULL);
    if (n <= 0) {
        dst[0] = '\0';
        return -1;
    }
    return 0;
}

int sp_appdata_dir(wchar_t *out, size_t outChars) {
    wchar_t base[MAX_PATH];
    base[0] = L'\0';
    if (FAILED(SHGetFolderPathW(NULL, CSIDL_LOCAL_APPDATA, NULL, 0, base))) {
        /* запасной вариант */
        const wchar_t *la = _wgetenv(L"LOCALAPPDATA");
        if (!la || !*la) return -1;
        if (wcslen(la) >= MAX_PATH) return -1;
        wcscpy_s(base, MAX_PATH, la);
    }
    if (_snwprintf(out, outChars, L"%s\\SimpleProxyWin", base) >= (int)outChars) return -1;
    CreateDirectoryW(out, NULL);
    return 0;
}

int sp_appdata_file(const wchar_t *name, wchar_t *out, size_t outChars) {
    wchar_t dir[MAX_PATH];
    if (sp_appdata_dir(dir, MAX_PATH) != 0) return -1;
    if (_snwprintf(out, outChars, L"%s\\%s", dir, name) >= (int)outChars) return -1;
    return 0;
}

void sp_format_wsa_error(int err, wchar_t *out, size_t outChars) {
    wchar_t *msg = NULL;
    DWORD flags = FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
                  FORMAT_MESSAGE_IGNORE_INSERTS;
    if (FormatMessageW(flags, NULL, (DWORD)err, 0, (LPWSTR)&msg, 0, NULL) && msg) {
        wcscpy_s(out, outChars, msg);
        LocalFree(msg);
        /* сдвигаем хвостовые \r\n */
        size_t len = wcslen(out);
        while (len > 0 && (out[len - 1] == L'\n' || out[len - 1] == L'\r')) out[--len] = L'\0';
    } else {
        _snwprintf(out, outChars, L"Winsock error %d", err);
    }
}

BOOL sp_is_admin(void) {
    BOOL isAdmin = FALSE;
    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    PSID adminGroup = NULL;
    if (AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                 DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &adminGroup)) {
        if (!CheckTokenMembership(NULL, adminGroup, &isAdmin)) isAdmin = FALSE;
        FreeSid(adminGroup);
    }
    return isAdmin;
}
