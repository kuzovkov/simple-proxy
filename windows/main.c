/*
 * main.c — точка входа simpleproxy_win.exe.
 *
 * Режимы: GUI (по умолчанию) и --no-gui (фоновый/скриптовый запуск одного профиля):
 *   simpleproxy_win.exe --no-gui [--profile <имя>]
 * Без --profile берётся первый полностью заполненный профиль.
 */
#include "engine.h"
#include "profile.h"
#include "log.h"
#include "util.h"
#include "tun.h"

#include <winsock2.h>
#include <windows.h>
#include <shellapi.h>
#include <stdio.h>
#include <string.h>

int gui_run(void);
int gui_load_store(void);
int gui_store_count(void);
const Profile *gui_store_get(int i);

static HANDLE g_exitEvt = NULL;

static BOOL WINAPI ctrl_handler(DWORD type) {
    (void)type;
    logw(L"Получен сигнал завершения — останавливаю движок...");
    engine_stop();
    if (g_exitEvt) SetEvent(g_exitEvt);
    return TRUE;
}

static const wchar_t *find_flag(int *argcW, wchar_t **argvW, const wchar_t *flag) {
    int i;
    for (i = 1; i < *argcW; ++i) {
        if (argvW[i] && wcscmp(argvW[i], flag) == 0) {
            /* убрать флаг из аргументов */
            int j;
            argvW[i] = NULL;
            for (j = i + 1; j < *argcW; ++j) { argvW[j - 1] = argvW[j]; argvW[j] = NULL; }
            (*argcW)--;
            return argvW[i]; /* NULL */
        }
    }
    return NULL;
}

static int run_no_gui(const wchar_t *profileName) {
    int i, found = -1;
    Profile p;

    AttachConsole(ATTACH_PARENT_PROCESS);
    log_init(TRUE);
    engine_init();
    tun_recover_orphans();

    if (gui_load_store() != 0)
        logw(L"profiles.json повреждён — старт с пустого списка");

    for (i = 0; i < gui_store_count(); ++i) {
        const Profile *cand = gui_store_get(i);
        if (!profile_is_complete(cand)) continue;
        if (profileName && *profileName) {
            wchar_t wname[192];
            utf8_to_utf16(cand->name[0] ? cand->name : cand->serverIp, wname, 192);
            if (wcscmp(wname, profileName) != 0) continue;
        }
        found = i;
        break;
    }
    if (found < 0) {
        logw(L"Нет подходящего заполненного профиля (--no-gui [--profile <имя>])");
        return 1;
    }
    p = *gui_store_get(found);

    {
        wchar_t err[256] = L"";
        if (engine_start(&p, err, 256) != 0) {
            logw(L"Ошибка запуска: %s", err);
            return 1;
        }
    }
    logw(L"Работаю в --no-gui. Ctrl+C для остановки.");

    g_exitEvt = CreateEventW(NULL, TRUE, FALSE, NULL);
    SetConsoleCtrlHandler(ctrl_handler, TRUE);
    WaitForSingleObject(g_exitEvt, INFINITE);
    engine_stop();
    return 0;
}

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE hPrev, PWSTR pCmdLine, int nShow) {
    WSADATA wsa;
    int rc = 0;
    int argcW = 0;
    wchar_t **argvW = CommandLineToArgvW(GetCommandLineW(), &argcW);
    BOOL noGui = FALSE;
    const wchar_t *profileName = NULL;
    int i;

    (void)hInst; (void)hPrev; (void)pCmdLine; (void)nShow;

    WSAStartup(MAKEWORD(2, 2), &wsa);

    /* разбор аргументов: --no-gui, --profile <name> */
    if (argvW) {
        for (i = 1; i < argcW; ++i) {
            if (wcscmp(argvW[i], L"--no-gui") == 0) noGui = TRUE;
            else if (wcscmp(argvW[i], L"--profile") == 0 && i + 1 < argcW) {
                profileName = argvW[i + 1];
                argvW[i + 1] = NULL;
            }
        }
    }
    (void)find_flag;

    if (noGui) {
        rc = run_no_gui(profileName);
    } else {
        log_init(FALSE);
        engine_init();
        tun_recover_orphans();
        if (gui_load_store() != 0)
            logw(L"profiles.json повреждён — старт с пустого списка");
        gui_run();
        engine_stop();
    }

    WSACleanup();
    return rc;
}
