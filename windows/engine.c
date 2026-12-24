#include "engine.h"
#include "http_proxy.h"
#include "tun.h"
#include "log.h"
#include "util.h"

#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include <windows.h>

static CRITICAL_SECTION g_engCs;
static volatile LONG g_running = 0;
static char g_runningId[40] = "";
static Profile g_runningProfile;
static wchar_t g_status[256] = L"Stopped";

static void set_status(const wchar_t *s) {
    EnterCriticalSection(&g_engCs);
    wcsncpy_s(g_status, 256, s, _TRUNCATE);
    LeaveCriticalSection(&g_engCs);
}

void engine_init(void) {
    InitializeCriticalSection(&g_engCs);
}

void engine_statusf(const wchar_t *fmt, ...) {
    wchar_t buf[256];
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf(buf, 256, fmt, ap);
    va_end(ap);
    buf[255] = L'\0';
    set_status(buf);
}

const wchar_t *engine_status(void) {
    static wchar_t copyBuf[256];
    const wchar_t *ret = copyBuf;
    EnterCriticalSection(&g_engCs);
    wcscpy_s(copyBuf, 256, g_status);
    LeaveCriticalSection(&g_engCs);
    return ret;
}

const char *engine_running_id(void) {
    static char idCopy[40];
    EnterCriticalSection(&g_engCs);
    strcpy_s(idCopy, sizeof(idCopy), g_runningId);
    LeaveCriticalSection(&g_engCs);
    return idCopy;
}

BOOL engine_is_running(void) {
    return InterlockedCompareExchange(&g_running, 0, 0) != 0;
}

static void stop_locked(void) {
    if (InterlockedCompareExchange(&g_running, 0, 0)) {
        switch (g_runningProfile.mode) {
        case SP_MODE_TUN:
            tun_stop();
            break;
        default:
            http_proxy_stop();
            break;
        }
        g_runningId[0] = '\0';
        InterlockedExchange(&g_running, 0);
        logw(L"Остановлено");
    }
    set_status(L"Stopped");
}

void engine_stop(void) {
    EnterCriticalSection(&g_engCs);
    stop_locked();
    LeaveCriticalSection(&g_engCs);
}

int engine_start(const Profile *p, wchar_t *err, size_t errc) {
    int rc;
    wchar_t myErr[256];

    if (err && errc) err[0] = L'\0';
    myErr[0] = L'\0';

    if (!profile_is_complete(p)) {
        if (err && errc) wcscpy_s(err, errc, L"Профиль не заполнен полностью");
        set_status(L"Error: профиль не заполнен");
        return -1;
    }

    EnterCriticalSection(&g_engCs);

    /* уже запущен этот же профиль — ничего не делаем */
    if (g_runningId[0] && strcmp(g_runningId, p->id) == 0 &&
        InterlockedCompareExchange(&g_running, 0, 0)) {
        LeaveCriticalSection(&g_engCs);
        return 0;
    }

    /* правило переключения: сначала полностью остановить текущий */
    stop_locked();

    g_runningProfile = *p;
    if (p->mode == SP_MODE_TUN) {
        rc = tun_start(p, myErr, 256);
    } else {
        rc = http_proxy_start(p, myErr, 256);
    }

    if (rc != 0) {
        wchar_t wname[160];
        utf8_to_utf16(p->name[0] ? p->name : p->serverIp, wname, 160);
        logw(L"Ошибка запуска '%s': %s", wname, myErr[0] ? myErr : L"неизвестная ошибка");
        {
            wchar_t st[256];
            _snwprintf(st, 256, L"Error: %s", myErr[0] ? myErr : L"start failed");
            set_status(st);
        }
        if (err && errc) wcscpy_s(err, errc, myErr);
        LeaveCriticalSection(&g_engCs);
        return -1;
    }

    strcpy_s(g_runningId, sizeof(g_runningId), p->id);
    InterlockedExchange(&g_running, 1);
    {
        wchar_t wname[160];
        utf8_to_utf16(p->name[0] ? p->name : p->serverIp, wname, 160);
        if (p->mode == SP_MODE_TUN) {
            engine_statusf(L"Running — TUN (Wintun) -> %s:%u", wname, (unsigned)p->serverPort);
        } else {
            engine_statusf(L"Running — HTTP CONNECT on 127.0.0.1:%u -> %s:%u",
                           (unsigned)p->localPort, wname, (unsigned)p->serverPort);
        }
    }
    LeaveCriticalSection(&g_engCs);
    return 0;
}
