#include "log.h"
#include "util.h"

#include <stdio.h>
#include <stdarg.h>
#include <time.h>

#define LOG_MAX_LINES 600
#define LOG_LINE_CHARS 300

static wchar_t g_lines[LOG_MAX_LINES][LOG_LINE_CHARS];
static unsigned long long g_seq = 0;      /* сколько строк было всего */
static CRITICAL_SECTION g_cs;
static BOOL g_csInited = FALSE;
static BOOL g_console = FALSE;
static FILE *g_logFile = NULL;

static void log_open_file(void) {
    wchar_t path[MAX_PATH];
    if (sp_appdata_file(L"app.log", path, MAX_PATH) == 0) {
        g_logFile = _wfopen(path, L"a, ccs=UTF-8");
    }
}

void log_init(BOOL toConsole) {
    if (!g_csInited) {
        InitializeCriticalSection(&g_cs);
        g_csInited = TRUE;
    }
    g_console = toConsole;
    if (toConsole) {
        /* чтобы кириллица в stdout работала при AttachConsole */
        SetConsoleOutputCP(CP_UTF8);
    }
    if (!g_logFile) log_open_file();
    logw(L"simpleproxy_win, сборка %s", SP_BUILD_VERSION_W);
}

void log_deinit(void) {
    EnterCriticalSection(&g_cs);
    if (g_logFile) { fclose(g_logFile); g_logFile = NULL; }
    LeaveCriticalSection(&g_cs);
}

static void log_store(const wchar_t *line) {
    size_t idx = (size_t)(g_seq % LOG_MAX_LINES);
    wcscpy_s(g_lines[idx], LOG_LINE_CHARS, line);
    g_seq++;
    if (g_logFile) {
        SYSTEMTIME st;
        GetLocalTime(&st);
        fputws(line, g_logFile);
        fputws(L"\n", g_logFile);
        fflush(g_logFile);
        (void)st;
    }
}

void logw(const wchar_t *fmt, ...) {
    wchar_t line[LOG_LINE_CHARS];
    wchar_t body[LOG_LINE_CHARS];
    SYSTEMTIME st;
    va_list ap;

    if (!g_csInited) {
        InitializeCriticalSection(&g_cs);
        g_csInited = TRUE;
    }

    va_start(ap, fmt);
    _vsnwprintf(body, LOG_LINE_CHARS, fmt, ap);
    va_end(ap);
    body[LOG_LINE_CHARS - 1] = L'\0';

    GetLocalTime(&st);
    _snwprintf(line, LOG_LINE_CHARS, L"[%02d:%02d:%02d] %s",
               st.wHour, st.wMinute, st.wSecond, body);
    line[LOG_LINE_CHARS - 1] = L'\0';

    EnterCriticalSection(&g_cs);
    log_store(line);
    if (g_console) {
        char utf8[LOG_LINE_CHARS * 3];
        utf16_to_utf8(line, utf8, sizeof(utf8));
        fputs(utf8, stdout);
        fputc('\n', stdout);
        fflush(stdout);
    }
    LeaveCriticalSection(&g_cs);
}

size_t log_fetch(unsigned long long *pSeq, wchar_t *out, size_t outChars) {
    size_t count = 0;
    out[0] = L'\0';
    if (!g_csInited) return 0;

    EnterCriticalSection(&g_cs);
    if (g_seq < *pSeq) {
        /* буфер перезаписался — начинаем с самых старых доступных */
        *pSeq = (g_seq > LOG_MAX_LINES) ? (g_seq - LOG_MAX_LINES) : 0;
    }
    while (*pSeq < g_seq) {
        size_t idx = (size_t)(*pSeq % LOG_MAX_LINES);
        size_t used = wcslen(out);
        size_t left = (used + 1 < outChars) ? (outChars - used - 1) : 0;
        if (left == 0) break; /* GUI всё равно ограничивает размер поля */
        wcscpy_s(out + used, left, g_lines[idx]);
        wcscat_s(out, outChars, L"\r\n");
        (*pSeq)++;
        count++;
    }
    LeaveCriticalSection(&g_cs);
    return count;
}
