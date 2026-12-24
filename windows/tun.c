/*
 * tun.c — TUN-режим поверх Wintun (см. tun.h).
 */
#include "tun.h"
#include "tcpstack.h"
#include "proto.h"
#include "engine.h"
#include "log.h"
#include "util.h"

#include <winsock2.h>
#include <windows.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <process.h>

#define TUN_ADAPTER_NAME L"SimpleProxy"
#define TUN_IP_HOST      0x0A420002u  /* 10.66.0.2, host order */
/* /32, НЕ /24: wintun — L3-драйвер без ARP, адрес-«шлюз» из подсети никогда
 * не разрешился бы (unicast уходил в blackhole — симптом «пропала сеть»).
 * Default-маршрут добавляется on-link: NextHop 0.0.0.0 + InterfaceIndex,
 * как это делает wireguard-windows. */
#define TUN_PREFIX_LEN   32
#define TUN_MTU          1360
#define TUN_SESSION_CAP  0x40000
#define TUN_JOURNAL      L"session.journal"

/* ---------- wintun.dll (динамическая загрузка) ---------- */

typedef HANDLE(WINAPI *pfn_WintunCreateAdapter)(PCWSTR, PCWSTR, const GUID *);
typedef HANDLE(WINAPI *pfn_WintunOpenAdapter)(PCWSTR);
typedef BOOL(WINAPI *pfn_WintunGetAdapterLUID)(HANDLE, PNET_LUID);
typedef HANDLE(WINAPI *pfn_WintunGetReadWaitEvent)(HANDLE);
typedef PVOID(WINAPI *pfn_WintunStartSession)(HANDLE, ULONG);
typedef VOID(WINAPI *pfn_WintunEndSession)(PVOID);
typedef BYTE *(WINAPI *pfn_WintunReceivePacket)(PVOID, SIZE_T *);
typedef VOID(WINAPI *pfn_WintunReleaseReceivePacket)(PVOID, const BYTE *);
typedef BYTE *(WINAPI *pfn_WintunAllocateSendPacket)(PVOID, SIZE_T);
typedef VOID(WINAPI *pfn_WintunSendPacket)(PVOID, const BYTE *);

static HMODULE g_wintun = NULL;
static pfn_WintunCreateAdapter pCreateAdapter;
static pfn_WintunOpenAdapter pOpenAdapter;
static pfn_WintunGetAdapterLUID pGetAdapterLUID;
static pfn_WintunGetReadWaitEvent pGetReadWaitEvent;
static pfn_WintunStartSession pStartSession;
static pfn_WintunEndSession pEndSession;
static pfn_WintunReceivePacket pReceivePacket;
static pfn_WintunReleaseReceivePacket pReleaseReceivePacket;
static pfn_WintunAllocateSendPacket pAllocateSendPacket;
static pfn_WintunSendPacket pSendPacket;

/* ---------- состояние сессии ---------- */

static HANDLE g_adapter = NULL;
static PVOID g_session = NULL;
static HANDLE g_readEvent = NULL;
static NET_LUID g_luid;
static NET_IFINDEX g_ifIndex = 0;
static volatile LONG g_stop = 1;
static HANDLE g_engineThread = NULL;
static HANDLE g_dnsThread = NULL;
static CRITICAL_SECTION g_tunCs;    /* защита записи в адаптер */
static BOOL g_csInited = FALSE;
static Profile g_tunProfile;
static SpServer g_dnsSrv;
static char g_dnsSrvIp[256] = "";
static char g_dnsSrvPwd[160] = "";

/* ---------- журнал (session.journal) ----------
 * Формат (ASCII, построчно):
 *   R <dest>/<prefix> <nexthop> <ifindex>   — добавленный маршрут
 *   A <adapter>                             — имя адаптера (информативно)
 *   D <cmd>                                 — DNS-настройка (информативно)
 * Записываем ДО применения изменения, удаляем файл после успешного отката.
 */

static FILE *journal_open_append(void) {
    wchar_t path[MAX_PATH];
    if (sp_appdata_file(TUN_JOURNAL, path, MAX_PATH) != 0) return NULL;
    return _wfopen(path, L"a");
}

static void journal_write_line(const char *line) {
    FILE *f = journal_open_append();
    if (!f) return;
    fprintf(f, "%s\n", line);
    fflush(f);
    fclose(f);
}

static void journal_delete(void) {
    wchar_t path[MAX_PATH];
    if (sp_appdata_file(TUN_JOURNAL, path, MAX_PATH) == 0) DeleteFileW(path);
}

static void journal_rollback(void) {
    wchar_t path[MAX_PATH];
    FILE *f;
    char line[256];
    int removed = 0;

    if (sp_appdata_file(TUN_JOURNAL, path, MAX_PATH) != 0) return;
    f = _wfopen(path, L"r");
    if (!f) return; /* нет журнала — всё чисто */

    logw(L"Найден журнал незавершённой TUN-сессии — откатываю осиротевшие изменения");
    while (fgets(line, sizeof(line), f)) {
        char dest[64], gw[64];
        unsigned plen = 0, idx = 0;
        MIB_IPFORWARD_ROW2 row;

        if (strncmp(line, "R ", 2) != 0) continue;
        if (sscanf(line + 2, "%63[^/]/%u %63s %u", dest, &plen, gw, &idx) != 4) continue;

        memset(&row, 0, sizeof(row));
        row.InterfaceIndex = (NET_IFINDEX)idx;
        row.DestinationPrefix.Prefix.si_family = AF_INET;
        row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr = inet_addr(dest);
        row.DestinationPrefix.PrefixLength = (UINT8)plen;
        row.NextHop.si_family = AF_INET;
        row.NextHop.Ipv4.sin_addr.S_un.S_addr = inet_addr(gw);

        if (DeleteIpForwardEntry2(&row) == NO_ERROR) removed++;
        /* ошибка = маршрут уже удалён системой (адаптер исчез) — это нормально */
    }
    fclose(f);
    if (removed) logw(L"Откат: удалено маршрутов: %d", removed);
    journal_delete();
}

void tun_recover_orphans(void) {
    journal_rollback();
}

/* ---------- маршруты ---------- */

static ULONG add_route_v4(const char *dest, UINT8 plen, const char *gw,
                          NET_IFINDEX ifIdx, NET_LUID luid, BOOL useLuid, ULONG metric) {
    MIB_IPFORWARD_ROW2 row;
    ULONG st;
    char jl[160];

    /* журнал до применения — чтобы падение между шагами не потеряло информацию */
    _snprintf(jl, sizeof(jl), "R %s/%u %s %u", dest, (unsigned)plen, gw, (unsigned)ifIdx);
    jl[sizeof(jl) - 1] = '\0';
    journal_write_line(jl);

    memset(&row, 0, sizeof(row));
    InitializeIpForwardEntry(&row);
    if (useLuid) row.InterfaceLuid = luid; /* как wireguard: интерфейс по LUID */
    else row.InterfaceIndex = ifIdx;
    row.DestinationPrefix.Prefix.si_family = AF_INET;
    row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr = inet_addr(dest);
    row.DestinationPrefix.PrefixLength = plen;
    row.NextHop.si_family = AF_INET;
    row.NextHop.Ipv4.sin_addr.S_un.S_addr = inet_addr(gw);
    row.Metric = metric;
    /* Protocol=0, Origin=NlroManual — как wireguard. RouteProtocolLocal заявляет
     * маршрут «внутренним» для TCP/IP-стека, и стек вправе снести его при
     * перестройке состояния интерфейса (маршрут добавлен, через секунды — нет). */
    row.Protocol = (NL_ROUTE_PROTOCOL)0;
    row.Origin = NlroManual;
    row.Publish = FALSE;

    st = CreateIpForwardEntry2(&row);
    return st;
}

/* Найти текущий default-маршрут IPv4 (кроме адаптера TUN). */
static BOOL find_default_v4(NET_IFINDEX skipIdx, char *gwText, size_t gwCap, NET_IFINDEX *phyIdx) {
    PMIB_IPFORWARD_TABLE2 table = NULL;
    ULONG i, best = 0xFFFFFFFFu;
    BOOL found = FALSE;

    if (GetIpForwardTable2(AF_INET, &table) != NO_ERROR) return FALSE;
    for (i = 0; i < table->NumEntries; ++i) {
        MIB_IPFORWARD_ROW2 *r = &table->Table[i];
        if (r->DestinationPrefix.PrefixLength != 0) continue;
        if (r->InterfaceIndex == skipIdx) continue;
        if (r->NextHop.si_family != AF_INET) continue;
        if (r->NextHop.Ipv4.sin_addr.S_un.S_addr == 0) continue;
        if (r->Metric < best) {
            PSTR s = inet_ntoa(r->NextHop.Ipv4.sin_addr);
            if (!s) continue;
            strncpy(gwText, s, gwCap - 1);
            gwText[gwCap - 1] = '\0';
            *phyIdx = r->InterfaceIndex;
            best = r->Metric;
            found = TRUE;
        }
    }
    FreeMibTable(table);
    return found;
}

/* ---------- адаптер / конфигурация ---------- */

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wcast-function-type"
static BOOL wintun_load(wchar_t *err, size_t errc) {
    HMODULE lib;
    if (g_wintun) return TRUE;
    lib = LoadLibraryW(L"wintun.dll");
    if (!lib) {
        if (err && errc)
            wcscpy_s(err, errc,
                     L"wintun.dll не найдена. Положите wintun.dll в папку с simpleproxy_win.exe "
                     L"(https://www.wintun.net)");
        return FALSE;
    }
    pCreateAdapter = (pfn_WintunCreateAdapter)GetProcAddress(lib, "WintunCreateAdapter");
    pOpenAdapter = (pfn_WintunOpenAdapter)GetProcAddress(lib, "WintunOpenAdapter");
    pGetAdapterLUID = (pfn_WintunGetAdapterLUID)GetProcAddress(lib, "WintunGetAdapterLUID");
    pGetReadWaitEvent = (pfn_WintunGetReadWaitEvent)GetProcAddress(lib, "WintunGetReadWaitEvent");
    pStartSession = (pfn_WintunStartSession)GetProcAddress(lib, "WintunStartSession");
    pEndSession = (pfn_WintunEndSession)GetProcAddress(lib, "WintunEndSession");
    pReceivePacket = (pfn_WintunReceivePacket)GetProcAddress(lib, "WintunReceivePacket");
    pReleaseReceivePacket = (pfn_WintunReleaseReceivePacket)GetProcAddress(lib, "WintunReleaseReceivePacket");
    pAllocateSendPacket = (pfn_WintunAllocateSendPacket)GetProcAddress(lib, "WintunAllocateSendPacket");
    pSendPacket = (pfn_WintunSendPacket)GetProcAddress(lib, "WintunSendPacket");
    if (!pCreateAdapter || !pGetAdapterLUID || !pGetReadWaitEvent || !pStartSession ||
        !pEndSession || !pReceivePacket || !pReleaseReceivePacket || !pAllocateSendPacket ||
        !pSendPacket) {
        FreeLibrary(lib);
        if (err && errc) wcscpy_s(err, errc, L"wintun.dll слишком старая/повреждена");
        return FALSE;
    }
    g_wintun = lib;
    return TRUE;
}
#pragma GCC diagnostic pop

/* Запуск скрытой команды (для netsh). 0 = успех (exit code 0). */
static int run_hidden_cmd(const wchar_t *cmdline, DWORD timeoutMs) {
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    wchar_t line[512];
    DWORD code = (DWORD)-1;

    if (wcslen(cmdline) >= 512) return -1;
    wcscpy_s(line, 512, cmdline);
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    if (!CreateProcessW(NULL, line, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi))
        return -1;
    if (WaitForSingleObject(pi.hProcess, timeoutMs) == WAIT_OBJECT_0)
        GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return (code == 0) ? 0 : (int)code;
}

/* Кто побеждает среди default-маршрутов: TRUE, если лучший (минимальный metric)
 * — на TUN-интерфейсе. logRoutes=TRUE — писать все дефолты в лог. */
static BOOL default_wins_tun(BOOL logRoutes) {
    PMIB_IPFORWARD_TABLE2 rtab = NULL;
    BOOL tunHas = FALSE, wins;
    ULONG i, bestNonTun = 0xFFFFFFFFu, bestTun = 0xFFFFFFFFu;

    if (GetIpForwardTable2(AF_INET, &rtab) != NO_ERROR) return FALSE;
    for (i = 0; i < rtab->NumEntries; ++i) {
        MIB_IPFORWARD_ROW2 *r = &rtab->Table[i];
        if (r->DestinationPrefix.PrefixLength != 0) continue;
        if (logRoutes) {
            char nh[64] = "";
            wchar_t wnh[96];
            if (r->NextHop.si_family == AF_INET)
                inet_ntop(AF_INET, &r->NextHop.Ipv4.sin_addr, nh, sizeof(nh));
            utf8_to_utf16(nh, wnh, 96);
            logw(L"Проверка: default 0.0.0.0/0 nh=%s if=%u metric=%u",
                 wnh, (unsigned)r->InterfaceIndex, (unsigned)r->Metric);
        }
        if (r->InterfaceIndex == g_ifIndex) {
            tunHas = TRUE;
            if (r->Metric < bestTun) bestTun = r->Metric;
        } else if (r->Metric < bestNonTun) {
            bestNonTun = r->Metric;
        }
    }
    FreeMibTable(rtab);
    /* Ничья по metric трактуется в пользу TUN: стек выбирает его тоже
     * (проверено на живой машине: трафик в TUN шёл при metric=0 у обоих). */
    wins = (tunHas && bestTun <= bestNonTun);
    return wins;
}

/* Самопроверка применённой конфигурации. Читает назад адрес, metric/MTU и
 * таблицу default-маршрутов: netsh может вернуть 0, ничего по сути не применив,
 * а без unicast-трафика в TUN сеть просто пропадает. Пишет в лог всё, что
 * реально видит IP-стек, и пытается починить default через netsh. */
static BOOL verify_configuration(void) {
    BOOL addrFound = FALSE;
    PMIB_UNICASTIPADDRESS_TABLE utab = NULL;
    MIB_IPINTERFACE_ROW ifRow;

    /* 1. адрес на TUN-адаптере */
    if (GetUnicastIpAddressTable(AF_INET, &utab) == NO_ERROR) {
        ULONG i;
        for (i = 0; i < utab->NumEntries; ++i) {
            MIB_UNICASTIPADDRESS_ROW *r = &utab->Table[i];
            char as[64];
            wchar_t was[96];
            if (r->InterfaceLuid.Value != g_luid.Value) continue;
            inet_ntop(AF_INET, &r->Address.Ipv4.sin_addr, as, sizeof(as));
            utf8_to_utf16(as, was, 96);
            logw(L"Проверка: адрес TUN = %s/%u", was, (unsigned)r->OnLinkPrefixLength);
            addrFound = TRUE;
        }
        FreeMibTable(utab);
    }
    if (!addrFound)
        logw(L"ВАЖНО: адрес 10.66.0.2 НЕ назначен на SimpleProxy — unicast в TUN не пойдёт");

    /* 2. metric / MTU интерфейса */
    memset(&ifRow, 0, sizeof(ifRow));
    ifRow.Family = AF_INET;
    ifRow.InterfaceLuid = g_luid;
    if (GetIpInterfaceEntry(&ifRow) == NO_ERROR) {
        logw(L"Проверка: TUN IPv4 metric=%u (auto=%u), MTU=%u",
             (unsigned)ifRow.Metric, (unsigned)ifRow.UseAutomaticMetric, (unsigned)ifRow.NlMtu);
        if (ifRow.UseAutomaticMetric || ifRow.Metric > 20)
            logw(L"ВАЖНО: metric TUN-адаптера не минимальный — default может выбираться мимо TUN");
    }

    /* 3. default-маршруты: список + кто побеждает */
    if (default_wins_tun(TRUE)) {
        logw(L"Проверка OK: default выбирается через TUN");
        return addrFound;
    }
    logw(L"ВАЖНО: default-маршрут не выбирается через TUN (if=%u) — пробую netsh",
         (unsigned)g_ifIndex);
    {
        int rc = run_hidden_cmd(
            L"netsh interface ipv4 add route prefix=0.0.0.0/0 interface=\"SimpleProxy\" "
            L"metric=1 store=active", 15000);
        if (rc != 0)
            rc = run_hidden_cmd(
                L"netsh interface ipv4 add route prefix=0.0.0.0/0 interface=\"SimpleProxy\" "
                L"nexthop=0.0.0.0 metric=1 store=active", 15000);
        if (rc == 0) logw(L"Default-маршрут через TUN добавлен netsh");
        else logw(L"netsh add route не помог (rc=%d) — проверьте вручную: "
                  L"route print 0.0.0.0 и netsh interface ipv4 show interfaces", rc);
    }
    Sleep(300);
    if (default_wins_tun(FALSE)) {
        logw(L"Перепроверка OK: после netsh default идёт через TUN");
        return addrFound;
    }
    logw(L"Перепроверка: default по-прежнему НЕ через TUN — сеть через туннель не пойдёт");
    return FALSE;
}

static void tun_set_dns(void) {
    /* DNS вешается на TUN-адаптер и исчезает вместе с ним — отдельного отката не требует.
     * netsh выбирается ради совместимости (SetInterfaceDnsSettings есть только Win8.1+). */
    int attempt, rc = -1;
    for (attempt = 0; attempt < 6 && rc != 0; ++attempt) {
        rc = run_hidden_cmd(
            L"netsh interface ip set dns name=\"SimpleProxy\" static 1.1.1.1 validate=no",
            15000);
        if (rc != 0) { Sleep(400); continue; }
        run_hidden_cmd(
            L"netsh interface ip add dns name=\"SimpleProxy\" 8.8.8.8 index=2 validate=no",
            15000);
    }
    journal_write_line("D netsh dns 1.1.1.1 8.8.8.8 on SimpleProxy");
    if (rc != 0) logw(L"Не удалось назначить DNS на TUN-адаптер (netsh rc=%d) — "
                      L"разрешение имён пойдёт через существующий шлюз", rc);
    else logw(L"DNS на TUN-адаптере: 1.1.1.1, 8.8.8.8");
}

/* Ждём, пока старый адаптер SimpleProxy будет полностью уничтожен: Wintun
 * удаляет адаптер АСИНХРОННО после CloseHandle. Пока он жив, WintunCreateAdapter
 * с тем же именем отдаёт 0xB7, а CreateUnicastIpAddressEntry на новом адаптере
 * может возвращать 0x57 из-за конфликта с полумёртвым адаптером/его адресом
 * (симптом: первый запуск TUN OK, повторный — «Адрес не назначен: 0x57»). */
static void wait_old_adapter_gone(void) {
    NET_LUID l;
    int waited = 0;
    while (ConvertInterfaceAliasToLuid(TUN_ADAPTER_NAME, &l) == NO_ERROR) {
        if (waited == 0)
            logw(L"Прошлый адаптер SimpleProxy ещё уничтожается — жду завершения...");
        Sleep(250);
        waited += 250;
        if (waited >= 15000) {
            logw(L"Адаптер так и не исчез за 15 с — продолжаю на свой риск");
            return;
        }
    }
    if (waited >= 250) logw(L"Старый адаптер уничтожен (подождал %d мс)", waited);
}

/* Снести 10.66.0.2, если он остался висеть на каком-либо интерфейсе
 * (полудестроированный адаптер прошлой сессии) — иначе создание адреса
 * на новом адаптере отбивается. */
static void purge_stale_tun_addr(void) {
    MIB_UNICASTIPADDRESS_TABLE *tab = NULL;
    ULONG i, killed = 0;
    if (GetUnicastIpAddressTable(AF_INET, &tab) != NO_ERROR) return;
    for (i = 0; i < tab->NumEntries; ++i) {
        MIB_UNICASTIPADDRESS_ROW *r = &tab->Table[i];
        if (r->Address.si_family == AF_INET &&
            r->Address.Ipv4.sin_addr.S_un.S_addr == htonl(TUN_IP_HOST)) {
            if (DeleteUnicastIpAddressEntry(r) == NO_ERROR) killed++;
        }
    }
    FreeMibTable(tab);
    if (killed) {
        logw(L"Удалены зависевшие адреса 10.66.0.2 от прошлых сессий: %u", (unsigned)killed);
        Sleep(200);
    }
}

static BOOL configure_ip_and_routes(wchar_t *err, size_t errc) {
    MIB_UNICASTIPADDRESS_ROW uniRow;
    MIB_IPINTERFACE_ROW ifRow;
    ULONG st = NO_ERROR;
    int attempt;
    char gwOrig[32] = "";
    NET_IFINDEX phyIdx = 0;
    char vpsIp[64];

    /* 1. адрес 10.66.0.2/32. Как в wireguard-windows: адреса ещё нет, поэтому
     * CreateUnicastIpAddressEntry по ОДНОМУ LUID (Set* на свежем wintun-адаптере
     * отдаёт 0x57 и ничего не создаёт). Сносим залежавшийся адрес и повторяем
     * Create, пока адаптер доконечается: на повторных запусках 0x57 — гонка с
     * асинхронным удалением прошлого адаптера. Fallback'и: Set*, затем netsh. */
    purge_stale_tun_addr();
    memset(&uniRow, 0, sizeof(uniRow));
    InitializeUnicastIpAddressEntry(&uniRow);
    uniRow.InterfaceLuid = g_luid;
    uniRow.Address.si_family = AF_INET;
    uniRow.Address.Ipv4.sin_addr.S_un.S_addr = htonl(TUN_IP_HOST);
    uniRow.OnLinkPrefixLength = TUN_PREFIX_LEN;
    uniRow.SkipAsSource = FALSE;
    uniRow.DadState = IpDadStatePreferred;
    uniRow.PreferredLifetime = 0xFFFFFFFFul;
    uniRow.ValidLifetime = 0xFFFFFFFFul;
    for (attempt = 0; ; ++attempt) {
        st = CreateUnicastIpAddressEntry(&uniRow);
        if (st == ERROR_OBJECT_ALREADY_EXISTS) { /* остался от прошлой сессии */
            DeleteUnicastIpAddressEntry(&uniRow);
            st = CreateUnicastIpAddressEntry(&uniRow);
        }
        if (st == NO_ERROR || attempt >= 10) break;
        if (attempt == 0)
            logw(L"CreateUnicastIpAddressEntry: 0x%08x — повторяю (адаптер, видимо, "
                 L"ещё регистрируется)", (unsigned)st);
        Sleep(400);
    }
    if (st != NO_ERROR) st = SetUnicastIpAddressEntry(&uniRow);
    if (st != NO_ERROR) {
        int attempt, rc = -1;
        char ipStr[40], maskStr[40];
        wchar_t wip[64], wmask[64], wcmd[256];
        struct in_addr a;
        ULONG m = (TUN_PREFIX_LEN >= 32) ? 0xFFFFFFFFul
                  : (TUN_PREFIX_LEN == 0 ? 0ul : (0xFFFFFFFFul << (32 - TUN_PREFIX_LEN)));
        logw(L"Create/SetUnicastIpAddressEntry: 0x%08x — пробую назначить адрес через netsh",
             (unsigned)st);
        a.S_un.S_addr = htonl(TUN_IP_HOST);
        strncpy(ipStr, inet_ntoa(a), sizeof(ipStr) - 1); ipStr[sizeof(ipStr) - 1] = '\0';
        a.S_un.S_addr = htonl(m);
        strncpy(maskStr, inet_ntoa(a), sizeof(maskStr) - 1); maskStr[sizeof(maskStr) - 1] = '\0';
        utf8_to_utf16(ipStr, wip, 64);
        utf8_to_utf16(maskStr, wmask, 64);
        _snwprintf(wcmd, 256, L"netsh interface ip add address name=\"%s\" %s %s",
                   TUN_ADAPTER_NAME, wip, wmask);
        for (attempt = 0; attempt < 4 && rc != 0; ++attempt) {
            rc = run_hidden_cmd(wcmd, 15000);
            if (rc != 0) Sleep(400);
        }
        if (rc != 0) {
            if (err && errc)
                _snwprintf(err, errc, L"Адрес не назначен: 0x%08x (netsh rc=%d)",
                           (unsigned)st, rc);
            return FALSE;
        }
        logw(L"Адрес %s/%u назначен через netsh", wip, (unsigned)TUN_PREFIX_LEN);
    }

    /* 2. metric 1 + MTU 1360. Низкий metric обязателен: без него on-link
     * default проигрывает маршруту физического адаптера и трафик в TUN не
     * идёт. На части Win10 SetIpInterfaceEntry возвращает 0x57 — netsh fallback. */
    {
        BOOL ifCfgOk = FALSE;
        int attempt, rc = -1;
        memset(&ifRow, 0, sizeof(ifRow));
        ifRow.Family = AF_INET;
        ifRow.InterfaceLuid = g_luid;
        st = GetIpInterfaceEntry(&ifRow);
        if (st == NO_ERROR) {
            ifRow.UseAutomaticMetric = FALSE;
            ifRow.Metric = 1;
            ifRow.NlMtu = TUN_MTU;
            st = SetIpInterfaceEntry(&ifRow);
            ifCfgOk = (st == NO_ERROR);
            if (!ifCfgOk)
                logw(L"SetIpInterfaceEntry (metric/MTU): 0x%08x — пробую через netsh",
                     (unsigned)st);
        } else {
            logw(L"GetIpInterfaceEntry: 0x%08x — metric/MTU через netsh", (unsigned)st);
        }
        if (!ifCfgOk) {
            for (attempt = 0; attempt < 4 && rc != 0; ++attempt) {
                rc = run_hidden_cmd(
                    L"netsh interface ipv4 set interface name=\"SimpleProxy\" metric=1 store=active",
                    15000);
                if (rc != 0) Sleep(400);
            }
            if (run_hidden_cmd(
                    L"netsh interface ipv4 set subinterface name=\"SimpleProxy\" "
                    L"mtu=1360 store=active", 15000) != 0)
                logw(L"netsh mtu=1360 не применился — оставлен MTU адаптера по умолчанию");
            if (rc != 0)
                logw(L"ВАЖНО: metric адаптера не понижен (netsh rc=%d) — TUN-маршрут "
                     L"может проигрывать физическому, трафик не пойдёт в туннель", rc);
            else
                logw(L"Metric=1 на TUN-адаптере через netsh");
        }
    }

    journal_write_line("A SimpleProxy");

    /* 3. найти исходный шлюз ДО добавления своего default-маршрута */
    BOOL haveGw = find_default_v4(g_ifIndex, gwOrig, sizeof(gwOrig), &phyIdx);

    /* 4. default-маршрут через TUN. NextHop 0.0.0.0 = on-link к интерфейсу:
     * «шлюз из подсети» на wintun использовать нельзя — ARP не отвечает никто. */
    st = add_route_v4("0.0.0.0", 0, "0.0.0.0", g_ifIndex, g_luid, TRUE, 0);
    if (st != NO_ERROR)
        logw(L"Добавление default-маршрута через TUN: 0x%08x", (unsigned)st);
    else
        logw(L"Default-маршрут on-link через TUN добавлен (metric адаптера решает выбор)");

    /* 5. ОБЯЗАТЕЛЬНЫЙ исключающий маршрут до VPS через исходный шлюз (антипетля) */
    strncpy(vpsIp, g_tunProfile.serverIp, sizeof(vpsIp) - 1);
    vpsIp[sizeof(vpsIp) - 1] = '\0';
    {
        struct addrinfo hints, *res = NULL;
        char v4[64] = "";
        wchar_t wv4[96], wgw[96], wvpsName[288];
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(vpsIp, NULL, &hints, &res) == 0 && res) {
            struct sockaddr_in *sa = (struct sockaddr_in *)res->ai_addr;
            strncpy(v4, inet_ntoa(sa->sin_addr), sizeof(v4) - 1);
            freeaddrinfo(res);
        } else if (res) {
            freeaddrinfo(res);
        }
        utf8_to_utf16(v4, wv4, 96);
        utf8_to_utf16(gwOrig, wgw, 96);
        utf8_to_utf16(g_tunProfile.serverIp, wvpsName, 288);
        if (!v4[0]) {
            logw(L"VPS '%s' не имеет IPv4-адреса — исключающий маршрут не добавлен, "
                 L"возможен риск петли маршрутизации", wvpsName);
        } else if (!haveGw) {
            logw(L"Исходный default-шлюз не найден — исключающий маршрут до %s не добавлен", wv4);
        } else {
            NET_LUID phyLuid;
            BOOL phyLuidOk;
            memset(&phyLuid, 0, sizeof(phyLuid));
            phyLuidOk = (ConvertInterfaceIndexToLuid(phyIdx, &phyLuid) == NO_ERROR);
            st = add_route_v4(v4, 32, gwOrig, phyIdx, phyLuid, phyLuidOk, 1);
            if (st != NO_ERROR)
                logw(L"Исключающий маршрут %s/32 -> %s: 0x%08x", wv4, wgw, (unsigned)st);
            else
                logw(L"Исключающий маршрут: %s/32 -> %s (физ. интерфейс %u)", wv4, wgw,
                     (unsigned)phyIdx);
        }
    }
    return TRUE;
}

/* ---------- запись в адаптер ---------- */

static void tun_send_ipv4(const BYTE *pkt, SIZE_T len, void *ctx) {
    BYTE *dst;
    (void)ctx;
    if (!g_session) return;
    EnterCriticalSection(&g_tunCs);
    dst = pAllocateSendPacket(g_session, len);
    if (!dst) { Sleep(2); dst = pAllocateSendPacket(g_session, len); }
    if (!dst) { Sleep(8); dst = pAllocateSendPacket(g_session, len); }
    if (dst) {
        memcpy(dst, pkt, len);
        pSendPacket(g_session, dst);
    } else {
        /* кольцо на 256 КБ заполняется только шквалом (пик загрузки страницы);
         * TCP приложения восстановит потерянное ретрансмитами */
        static LONG drops = 0;
        LONG d = InterlockedIncrement(&drops);
        if (d % 100 == 1) logw(L"TUN: кольцо переполнено, пакет отброшен (#%d)", (int)d);
    }
    LeaveCriticalSection(&g_tunCs);
}

/* ---------- DNS через туннель (UDP/53 -> DNS-over-TCP) ---------- */

typedef struct {
    uint32_t srcIp, dstIp;   /* host order; dstIp = адрес DNS-сервера из пакета */
    uint16_t srcPort;        /* host order */
    uint16_t len;
    BYTE payload[1024];
} DnsItem;

#define DNS_QUEUE_MAX 24
static DnsItem g_dnsQueue[DNS_QUEUE_MAX];
static int g_dnsHead = 0, g_dnsCount = 0;
static CRITICAL_SECTION g_dnsCs;
static HANDLE g_dnsWake = NULL;

static uint32_t dns_csum(const BYTE *p, size_t n, uint32_t sum) {
    while (n > 1) { sum += (uint32_t)((p[0] << 8) | p[1]); p += 2; n -= 2; }
    if (n == 1) sum += (uint32_t)(p[0] << 8);
    return sum;
}
static uint16_t dns_csum_fin(uint32_t s) {
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    return (uint16_t)(~s & 0xffff);
}

static BOOL dns_enqueue(const BYTE *ipPkt, SIZE_T udpOff, SIZE_T payloadOff, SIZE_T payloadLen) {
    DnsItem *it;
    BOOL ok = FALSE;
    if (payloadLen > sizeof(((DnsItem *)0)->payload)) return FALSE;

    EnterCriticalSection(&g_dnsCs);
    if (g_dnsCount < DNS_QUEUE_MAX) {
        it = &g_dnsQueue[(g_dnsHead + g_dnsCount) % DNS_QUEUE_MAX];
        it->srcIp = ntohl(*(const uint32_t *)(ipPkt + 12));
        it->dstIp = ntohl(*(const uint32_t *)(ipPkt + 16));
        it->srcPort = ntohs(*(const uint16_t *)(ipPkt + udpOff));
        it->len = (uint16_t)payloadLen;
        memcpy(it->payload, ipPkt + payloadOff, payloadLen);
        g_dnsCount++;
        ok = TRUE;
    }
    LeaveCriticalSection(&g_dnsCs);
    if (ok && g_dnsWake) SetEvent(g_dnsWake);
    return ok;
}

static BOOL dns_dequeue(DnsItem *out) {
    BOOL ok = FALSE;
    EnterCriticalSection(&g_dnsCs);
    if (g_dnsCount > 0) {
        memcpy(out, &g_dnsQueue[g_dnsHead], sizeof(*out));
        g_dnsHead = (g_dnsHead + 1) % DNS_QUEUE_MAX;
        g_dnsCount--;
        ok = TRUE;
    }
    LeaveCriticalSection(&g_dnsCs);
    return ok;
}

static void dns_process(const DnsItem *it) {
    static LONG procCount = 0;
    static LONG failCount = 0;
    LONG pn = InterlockedIncrement(&procCount);
    char host[32];
    wchar_t whost[64];
    wchar_t derr[160];
    SOCKET sock;
    BYTE qbuf[2 + sizeof(((DnsItem *)0)->payload)];
    BYTE rb[2];
    BYTE resp[2048];
    uint16_t rlen;
    static LONG qcount = 0;

    _snprintf(host, sizeof(host), "%u.%u.%u.%u",
              (unsigned)(it->dstIp >> 24) & 0xff, (unsigned)(it->dstIp >> 16) & 0xff,
              (unsigned)(it->dstIp >> 8) & 0xff, (unsigned)(it->dstIp & 0xff));
    host[sizeof(host) - 1] = '\0';
    utf8_to_utf16(host, whost, 64);

    /* трасса: поток жив и добрался до dial (иначе DNS-мост молча не работает) */
    if (pn <= 5 || pn % 100 == 0)
        logw(L"DNS-поток: dial к %s:53, обработано #%d", whost, (int)pn);

    sock = sp_dial(&g_dnsSrv, host, 53, derr, 160);
    if (sock == INVALID_SOCKET) {
        LONG q = InterlockedIncrement(&qcount);
        if (q <= 10 || q % 50 == 0)
            logw(L"DNS tunnel dial to %s:53 failed: %s", whost, derr);
        return;
    }

    {
        /* ВАЖНО: после sp_dial весь трафик туннеля XOR-обфусцирован в ОБЕ
         * стороны (см. proto.h и relay в proxy_server.c). Раньше DNS-мост
         * писал запрос и читал ответ ОТКРЫТЫМИ байтами: сервер расшифровывал
         * запрос в мусор, а ответ приходил XOR-ным — DNS не резолвил ничего,
         * в логе тишина. Плюс qbe = htons() + побайтовая распаковка давали
         * двойной swap (префикс длины шёл перевёрнутым). */
        LONG f;
        qbuf[0] = (BYTE)(it->len >> 8); /* DNS-over-TCP: 2-байтная длина BE */
        qbuf[1] = (BYTE)it->len;
        memcpy(qbuf + 2, it->payload, it->len);
        sp_xor(qbuf, (int)(2 + it->len), g_dnsSrv.xorKey);
        if (guaranteed_send(sock, qbuf, (int)(2 + it->len)) != 0) {
            f = InterlockedIncrement(&failCount);
            if (f <= 10 || f % 50 == 0)
                logw(L"DNS-поток: не отправили запрос %s:53 (#%d)", whost, (int)f);
            closesocket(sock);
            return;
        }
        if (guaranteed_recv(sock, rb, 2) != 0) {
            f = InterlockedIncrement(&failCount);
            if (f <= 10 || f % 50 == 0)
                logw(L"DNS-поток: нет ответа от %s:53 (timeout/закрытие) (#%d)",
                     whost, (int)f);
            closesocket(sock);
            return;
        }
        sp_xor(rb, 2, g_dnsSrv.xorKey);
        rlen = (uint16_t)((rb[0] << 8) | rb[1]);
        if (rlen == 0 || rlen > sizeof(resp)) {
            f = InterlockedIncrement(&failCount);
            if (f <= 10 || f % 50 == 0)
                logw(L"DNS-поток: неверная длина ответа от %s:53: %u (#%d)",
                     whost, (unsigned)rlen, (int)f);
            closesocket(sock);
            return;
        }
        if (guaranteed_recv(sock, resp, rlen) != 0) {
            f = InterlockedIncrement(&failCount);
            if (f <= 10 || f % 50 == 0)
                logw(L"DNS-поток: обрыв ответа от %s:53 (#%d)", whost, (int)f);
            closesocket(sock);
            return;
        }
        sp_xor(resp, rlen, g_dnsSrv.xorKey);
    }
    closesocket(sock);

    /* собрать IPv4+UDP-ответ приложению */
    {
        BYTE pkt[20 + 8 + 2048];
        BYTE *ip = pkt, *ud = pkt + 20;
        SIZE_T total = 20 + 8 + rlen;
        if (total > 1472) return; /* в MTU не влезает — дропаем */

        memset(pkt, 0, 28);
        ip[0] = 0x45;
        ip[2] = (BYTE)(total >> 8); ip[3] = (BYTE)total;
        ip[6] = 0x40; /* DF: бит 0x40 в байте 6 (байт 5 — младший байт ID) */
        ip[8] = 64;
        ip[9] = 17;
        *(uint32_t *)(ip + 12) = htonl(it->dstIp);
        *(uint32_t *)(ip + 16) = htonl(it->srcIp);
        *(uint16_t *)(ip + 10) = dns_csum_fin(dns_csum(ip, 20, 0));

        *(uint16_t *)(ud + 0) = htons(53);
        *(uint16_t *)(ud + 2) = htons(it->srcPort);
        *(uint16_t *)(ud + 4) = htons((uint16_t)(8 + rlen));
        memcpy(ud + 8, resp, rlen);

        {
            uint32_t sum = 0;
            sum += (it->dstIp >> 16) & 0xffff; sum += it->dstIp & 0xffff;
            sum += (it->srcIp >> 16) & 0xffff; sum += it->srcIp & 0xffff;
            sum += 17;
            sum += (uint32_t)(8 + rlen);
            sum = dns_csum(ud, 8 + rlen, sum);
            *(uint16_t *)(ud + 6) = htons(dns_csum_fin(sum));
        }
        tun_send_ipv4(pkt, total, NULL);
    }
    {
        LONG q = InterlockedIncrement(&qcount);
        if (q <= 10 || q % 50 == 0)
            logw(L"DNS через туннель: ответ от %s (%u bytes) (#%d)", whost, (unsigned)rlen, (int)q);
    }
}

static unsigned __stdcall dns_thread(void *arg) {
    DnsItem it;
    (void)arg;
    logw(L"DNS-поток запущен");
    for (;;) {
        WaitForSingleObject(g_dnsWake, 300);
        if (g_stop) {
            /* дропаем очередь */
            EnterCriticalSection(&g_dnsCs);
            g_dnsCount = 0; g_dnsHead = 0;
            LeaveCriticalSection(&g_dnsCs);
            break;
        }
        while (dns_dequeue(&it)) dns_process(&it);
    }
    return 0;
}

/* ---------- engine-поток: чтение пакетов из TUN ---------- */

static void dispatch_packet(const BYTE *pkt, SIZE_T len) {
    SIZE_T ipHl;
    BYTE proto;
    static LONG udpDrops = 0, icmpDrops = 0, otherDrops = 0;

    if (len < 20 || (pkt[0] >> 4) != 4) return;
    ipHl = (SIZE_T)(pkt[0] & 0x0F) * 4;
    if (ipHl < 20 || len < ipHl + 8) return;
    /* Фрагменты (MF или offset) не поддерживаем. DF (бит 0x40) — НЕ фрагмент:
     * Windows ставит DF на все обычные пакеты, дропать по нему нельзя. */
    if (((pkt[6] & 0x20) != 0) || ((pkt[6] & 0x1F) != 0) || pkt[7] != 0) return;
    proto = pkt[9];

    switch (proto) {
    case 6: /* TCP */
        tstack_packet_tcp(pkt, len);
        break;
    case 17: { /* UDP */
        SIZE_T udpOff = ipHl;
        SIZE_T payloadOff = udpOff + 8;
        uint16_t udpLen = (uint16_t)((pkt[udpOff + 4] << 8) | pkt[udpOff + 5]);
        uint16_t dport = (uint16_t)((pkt[udpOff + 2] << 8) | pkt[udpOff + 3]);
        SIZE_T payloadLen;
        if (udpLen >= 8) {
            payloadLen = (SIZE_T)(udpLen - 8);
            if (payloadOff + payloadLen > len) payloadLen = len - payloadOff;
        } else payloadLen = 0;

        if (dport == 53 && payloadLen > 0) {
            static LONG dnsGot = 0;
            LONG g = InterlockedIncrement(&dnsGot);
            if (g <= 3 || g % 100 == 0) {
                uint32_t d = ntohl(*(const uint32_t *)(pkt + 16));
                logw(L"TUN: DNS-запрос от приложения к %u.%u.%u.%u:53 (#%d)",
                     (unsigned)((d >> 24) & 0xff), (unsigned)((d >> 16) & 0xff),
                     (unsigned)((d >> 8) & 0xff), (unsigned)(d & 0xff), (int)g);
            }
            dns_enqueue(pkt, udpOff, payloadOff, payloadLen);
        } else {
            LONG d = InterlockedIncrement(&udpDrops);
            if (d <= 20 || d % 200 == 0)
                logw(L"TUN: UDP на порт %u отброшен (сервер simple-proxy TCP-only) #%d",
                     (unsigned)dport, (int)d);
        }
        break;
    }
    case 1: {
        LONG d = InterlockedIncrement(&icmpDrops);
        if (d <= 5) logw(L"TUN: ICMP отброшен (через туннель не поддерживается)");
        break;
    }
    default: {
        LONG d = InterlockedIncrement(&otherDrops);
        if (d <= 5) logw(L"TUN: протокол %u отброшен", (unsigned)proto);
        break;
    }
    }
}

static unsigned __stdcall engine_thread(void *arg) {
    ULONGLONG lastTick = 0;
    (void)arg;
    for (;;) {
        BYTE *pkt;
        SIZE_T size;

        if (g_stop) break;
        WaitForSingleObject(g_readEvent, 500);
        if (g_stop) break;

        for (;;) {
            pkt = pReceivePacket(g_session, &size);
            if (!pkt) break;
            dispatch_packet(pkt, size);
            pReleaseReceivePacket(g_session, pkt);
        }

        {
            ULONGLONG now = GetTickCount64();
            if (now - lastTick >= 1000) {
                lastTick = now;
                tstack_tick();
            }
        }
    }
    return 0;
}

/* ---------- старт/стоп ---------- */

static void close_adapter(void) {
    if (g_session && g_adapter) pEndSession(g_session);
    g_session = NULL;
    if (g_adapter) CloseHandle(g_adapter);
    g_adapter = NULL;
    g_readEvent = NULL;
}

int tun_start(const Profile *p, wchar_t *err, size_t errc) {
    unsigned tid;
    wchar_t wvps[288];

    if (err && errc) err[0] = L'\0';

    if (!sp_is_admin()) {
        if (err && errc) wcscpy_s(err, errc,
            L"TUN-режим требует прав администратора (создание адаптера и маршрутов)");
        return -1;
    }
    if (!wintun_load(err, errc)) return -1;

    if (!g_csInited) {
        InitializeCriticalSection(&g_tunCs);
        InitializeCriticalSection(&g_dnsCs);
        g_csInited = TRUE;
    }
    journal_rollback(); /* осиротевшие изменения прошлой сессии */

    /* прошлый адаптер удаляется асинхронно — дождёмся, иначе создание/адрес
     * на повторном старте отбиваются (0xB7 / 0x57) */
    wait_old_adapter_gone();

    {
        int cattempt;
        for (cattempt = 0; ; ++cattempt) {
            g_adapter = pCreateAdapter(TUN_ADAPTER_NAME, TUN_ADAPTER_NAME, NULL);
            if (g_adapter) break;
            if (GetLastError() != ERROR_OBJECT_ALREADY_EXISTS || cattempt >= 20) break;
            if (cattempt == 0)
                logw(L"WintunCreateAdapter: адаптер ещё существует — повторяю создание...");
            Sleep(500);
        }
    }
    if (!g_adapter) {
        DWORD e = GetLastError();
        if (err && errc)
            _snwprintf(err, errc,
                       L"WintunCreateAdapter failed (0x%08x). Нужны права администратора; "
                       L"если адаптер остался от старой версии — удалите его: "
                       L"netsh interface delete interface \"SimpleProxy\"", (unsigned)e);
        return -1;
    }
    if (!pGetAdapterLUID(g_adapter, &g_luid)) {
        if (err && errc) wcscpy_s(err, errc, L"WintunGetAdapterLUID failed");
        close_adapter();
        return -1;
    }
    g_session = pStartSession(g_adapter, TUN_SESSION_CAP);
    if (!g_session) {
        if (err && errc) wcscpy_s(err, errc, L"WintunStartSession failed");
        close_adapter();
        return -1;
    }
    g_readEvent = pGetReadWaitEvent(g_adapter);
    if (ConvertInterfaceLuidToIndex(&g_luid, &g_ifIndex) != NO_ERROR) g_ifIndex = 0;

    g_tunProfile = *p;
    strncpy(g_dnsSrvIp, p->serverIp, sizeof(g_dnsSrvIp) - 1);
    g_dnsSrvIp[sizeof(g_dnsSrvIp) - 1] = '\0';
    strncpy(g_dnsSrvPwd, p->password, sizeof(g_dnsSrvPwd) - 1);
    g_dnsSrvPwd[sizeof(g_dnsSrvPwd) - 1] = '\0';
    g_dnsSrv.serverIp = g_dnsSrvIp;
    g_dnsSrv.serverPort = p->serverPort;
    g_dnsSrv.xorKey = p->xorByte;
    g_dnsSrv.password = g_dnsSrvPwd;

    if (!configure_ip_and_routes(err, errc)) {
        close_adapter();
        return -1;
    }
    tun_set_dns();
    if (!verify_configuration())
        logw(L"ВАЖНО: конфигурация TUN применена НЕ полностью — смотрите строки «Проверка/ВАЖНО» выше");

    InterlockedExchange(&g_stop, 0);
    tstack_init(tun_send_ipv4, NULL, TUN_IP_HOST, &g_tunProfile);
    {
        /* антипетля: заблокировать сессии на сам VPS (ipv4:port) */
        struct addrinfo hints, *res = NULL;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(g_tunProfile.serverIp, NULL, &hints, &res) == 0 && res) {
            struct sockaddr_in *sa = (struct sockaddr_in *)res->ai_addr;
            tstack_block_target(ntohl(sa->sin_addr.S_un.S_addr), g_tunProfile.serverPort);
            freeaddrinfo(res);
        } else if (res) freeaddrinfo(res);
    }

    if (!g_dnsWake) g_dnsWake = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_dnsThread = (HANDLE)_beginthreadex(NULL, 131072, dns_thread, NULL, 0, &tid);
    g_engineThread = (HANDLE)_beginthreadex(NULL, 196608, engine_thread, NULL, 0, &tid);
    if (!g_engineThread || !g_dnsThread) {
        InterlockedExchange(&g_stop, 1);
        if (g_engineThread) WaitForSingleObject(g_engineThread, 2000);
        if (g_dnsThread) WaitForSingleObject(g_dnsThread, 2000);
        tstack_stop();
        journal_rollback();
        close_adapter();
        if (err && errc) wcscpy_s(err, errc, L"_beginthreadex failed");
        return -1;
    }

    utf8_to_utf16(g_tunProfile.serverIp, wvps, 288);
    logw(L"TUN-адаптер 'SimpleProxy' поднят: 10.66.0.2/%u, MTU %d, ifIndex=%u (сборка %s)",
         (unsigned)TUN_PREFIX_LEN, TUN_MTU, (unsigned)g_ifIndex, SP_BUILD_VERSION_W);
    logw(L"TUN: маршрутизация активных профилей через XOR-туннель -> %s:%u",
         wvps, (unsigned)g_tunProfile.serverPort);
    return 0;
}

void tun_stop(void) {
    if (g_adapter) {
        InterlockedExchange(&g_stop, 1);
        if (g_engineThread) {
            WaitForSingleObject(g_engineThread, 3000);
            CloseHandle(g_engineThread);
            g_engineThread = NULL;
        }
        if (g_dnsThread) {
            if (g_dnsWake) SetEvent(g_dnsWake);
            WaitForSingleObject(g_dnsThread, 3000);
            CloseHandle(g_dnsThread);
            g_dnsThread = NULL;
        }
        tstack_stop();
        journal_rollback(); /* снять исключающий маршрут (routes к TUN уходят вместе с адаптером) */
        close_adapter();
        logw(L"TUN: адаптер удалён, маршруты откачены");
    }
}
