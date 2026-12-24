/*
 * tcpstack.c — минимальный TCP-стек поверх TUN (см. tcpstack.h).
 *
 * Сессия = 4-кортеж (appIP:appPort <-> adapterIP:dstPort).
 *  - SYN из TUN -> SYN-ACK от имени РЕАЛЬНОЙ цели (dstIP, «masking» как в netstack)
 *    + фоновый поток: dialTunnel на dstIP:dstPort, затем двусторонний перенос данных.
 *  - app->tunnel: данные кладутся в кольцо appToTun; ACK продвигается только если место
 *    есть (нет места -> не ACK-аем, ОС-стек приложения сам ретрансмитит) — это и flow control.
 *  - tunnel->app: данные кладутся в кольцо tunToApp и сегментируются с учётом окна
 *    заявителя; ретрансмит — на дубликат ACK / открытие окна.
 */
#include "tcpstack.h"
#include "proto.h"
#include "log.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <process.h>
#include <ws2tcpip.h>

#define TS_SESSION_MAX   400
#define TS_MSS           1320
#define TS_APP_RING_CAP  (128u * 1024u)
#define TS_TUN_RING_CAP  (256u * 1024u)
#define TS_IDLE_MS       (300ull * 1000ull)

/* TCP flags */
#define FL_FIN 0x01
#define FL_SYN 0x02
#define FL_RST 0x04
#define FL_PSH 0x08
#define FL_ACK 0x10

enum { ST_FREE = 0, ST_SYNRCVD, ST_ESTAB, ST_FIN_APP, ST_KILLING };

typedef struct {
    BYTE *buf;
    SIZE_T cap, head, count;
} Ring;

typedef struct Session {
    int inUse;
    CRITICAL_SECTION cs;
    uint32_t appIp, dstIp;     /* host order */
    uint16_t appPort, dstPort; /* host order */
    int state;

    SOCKET tunnel;           /* INVALID_SOCKET пока не подключили */
    int tunnelReady;         /* 0 = коннект, 1 = готов, 2 = ошибка, 3 = закрыт worker'ом */
    BOOL wroteFinToTunnel;
    BOOL finSentToApp;
    BOOL dataToAppLogged;   /*Diagnostic: первый поток данных приложению учтён */

    /* our -> app */
    uint32_t iss, sndUna, sndSentEnd, peerWin;
    /* app -> us */
    uint32_t rcvNxt;

    Ring appToTun;
    Ring tunToApp;

    HANDLE worker;
    volatile LONG quit;
    ULONGLONG lastActivity;
} Session;

/* ---- конфигурация стека (инициализируется tstack_init) ---- */
static TunSendIPv4 g_sendFn = NULL;
static void *g_sendCtx = NULL;
static uint32_t g_ourIp = 0;
static char g_srvIp[256] = "";
static char g_srvPwd[160] = "";
static SpServer g_srv;
static LONG g_ipId = 1;
static LONG g_isnMix = 0;
static uint32_t g_blockIp = 0;   /* антипетля: VPS IP (host order) */
static uint16_t g_blockPort = 0;
static ULONGLONG g_blockLog = 0;

static Session g_sessions[TS_SESSION_MAX];

/* ---------------- ring ---------------- */

static int ring_init(Ring *r, SIZE_T cap) {
    r->buf = (BYTE *)malloc(cap);
    if (!r->buf) return -1;
    r->cap = cap;
    r->head = r->count = 0;
    return 0;
}

static void ring_free(Ring *r) {
    free(r->buf);
    r->buf = NULL;
    r->cap = r->head = r->count = 0;
}

static SIZE_T ring_space(const Ring *r) { return r->cap - r->count; }

static void ring_push(Ring *r, const BYTE *d, SIZE_T n) {
    SIZE_T first = r->cap - r->head;
    if (n > first) {
        memcpy(r->buf + r->head, d, first);
        memcpy(r->buf, d + first, n - first);
    } else {
        memcpy(r->buf + r->head, d, n);
    }
    r->head = (r->head + n) % r->cap;
    r->count += n;
}

static SIZE_T ring_peek(const Ring *r, SIZE_T off, BYTE *dst, SIZE_T n) {
    SIZE_T pos, first;
    if (off >= r->count) return 0;
    if (n > r->count - off) n = r->count - off;
    pos = (r->head + r->cap - r->count + off) % r->cap;
    first = r->cap - pos;
    if (n > first) {
        memcpy(dst, r->buf + pos, first);
        memcpy(dst + first, r->buf, n - first);
    } else {
        memcpy(dst, r->buf + pos, n);
    }
    return n;
}

static void ring_pop_front(Ring *r, SIZE_T n) {
    if (n > r->count) n = r->count;
    r->head = (r->head + n) % r->cap;
    r->count -= n;
}

/* ---------------- checksums / byte helpers ---------------- */

static uint32_t csum_add(const BYTE *p, size_t n, uint32_t sum) {
    while (n > 1) {
        sum += (uint32_t)((p[0] << 8) | p[1]);
        p += 2;
        n -= 2;
    }
    if (n == 1) sum += (uint32_t)(p[0] << 8);
    return sum;
}

static uint16_t csum_finish(uint32_t s) {
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    return (uint16_t)(~s & 0xffff);
}

static int seq_gt(uint32_t a, uint32_t b) { return (int32_t)(a - b) > 0; }
static int seq_ge(uint32_t a, uint32_t b) { return (int32_t)(a - b) >= 0; }

static uint32_t be32(const BYTE *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static void put_be32(BYTE *p, uint32_t v) {
    p[0] = (BYTE)(v >> 24); p[1] = (BYTE)(v >> 16); p[2] = (BYTE)(v >> 8); p[3] = (BYTE)v;
}
static uint16_t be16(const BYTE *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static void put_be16(BYTE *p, uint16_t v) { p[0] = (BYTE)(v >> 8); p[1] = (BYTE)v; }

static void ip_to_str(uint32_t ipHostOrder, char *out, size_t outc) {
    struct in_addr ina;
    ina.s_addr = htonl(ipHostOrder);
    inet_ntop(AF_INET, &ina, out, (socklen_t)outc);
}

/*
 * Собрать и отправить IPv4+TCP сегмент от адаптера к приложению.
 * opt != NULL — добавляет TCP-опции (len кратен 4).
 */
static void send_tcp(Session *s, uint32_t seq, uint32_t ack, BYTE flags,
                     const BYTE *payload, SIZE_T plen, const BYTE *opt, SIZE_T optLen) {
    static const SIZE_T maxOpt = 4;
    BYTE pkt[40 + 4 + TS_MSS];
    BYTE *ip, *tc;
    SIZE_T total;
    uint32_t win;

    if (plen > TS_MSS) return;
    if (optLen > maxOpt) return;

    memset(pkt, 0, sizeof(pkt));
    ip = pkt;
    tc = pkt + 20;

    /* IPv4 */
    ip[0] = 0x45;
    total = 20 + 20 + optLen + plen;
    put_be16(ip + 2, (uint16_t)total);
    put_be16(ip + 4, (uint16_t)(InterlockedIncrement(&g_ipId) & 0xffff));
    ip[6] = 0x40; /* DF: бит 0x40 в байте 6 (байт 5 — младший байт ID) */
    ip[8] = 64;   /* TTL */
    ip[9] = 6;    /* TCP */
    /* src = РЕАЛЬНЫЙ адрес цели (приём «masking», как в gVisor netstack Android-моста):
     * сокет приложения подключался к dstIp и ждёт ответ именно от него. С адресом
     * адаптера (10.66.0.2) в src Windows не сопоставлял пакет с сокетом по
     * 4-кортежу — SYN-ACK отбрасывались, рукопожатие не завершалось никогда,
     * приложения бесконечно переподключались («сеть пропала» при живых туннелях). */
    put_be32(ip + 12, s->dstIp);
    put_be32(ip + 16, s->appIp);
    put_be16(ip + 10, csum_finish(csum_add(ip, 20, 0)));

    /* TCP */
    put_be16(tc + 0, s->dstPort);
    put_be16(tc + 2, s->appPort);
    put_be32(tc + 4, seq);
    put_be32(tc + 8, ack);
    tc[12] = (BYTE)(((20 + optLen) / 4) << 4);
    tc[13] = flags;

    win = 65535u;
    if (!(flags & FL_SYN)) {
        SIZE_T freeSpace;
        EnterCriticalSection(&s->cs);
        freeSpace = ring_space(&s->appToTun);
        LeaveCriticalSection(&s->cs);
        win = (freeSpace > 65535u) ? 65535u : (uint32_t)freeSpace;
    }
    put_be16(tc + 14, (uint16_t)win);

    if (optLen) memcpy(tc + 20, opt, optLen);
    if (plen) memcpy(tc + 20 + optLen, payload, plen);

    /* контрольная сумма TCP с псевдозаголовком (src = dstIp, см. IP-заголовок) */
    {
        uint32_t sum = 0;
        sum += (s->dstIp >> 16) & 0xffff; sum += s->dstIp & 0xffff;
        sum += (s->appIp >> 16) & 0xffff; sum += s->appIp & 0xffff;
        sum += 6;
        sum += (uint32_t)(20 + optLen + plen);
        sum = csum_add(tc, 20 + optLen + plen, sum);
        put_be16(tc + 16, csum_finish(sum));
    }

    g_sendFn(pkt, total, g_sendCtx);
}

/* переслать сколько можно данных tunnel->app в окне заявителя; вызывается под cs */
static void flush_tx_locked(Session *s) {
    int guard = 128; /* сколько сегментов за раз максимум */
    while (guard--) {
        SIZE_T outstanding, avail, n;
        uint32_t win;
        BYTE payload[TS_MSS];

        /* ST_FIN_APP тоже отдаём данные: сервер мог прислать ответ и закрыть
         * свою сторону, пока приложение уже успело закрыть свою */
        if (s->state != ST_ESTAB && s->state != ST_FIN_APP) return;
        win = s->peerWin;
        if (win == 0) return;

        outstanding = (SIZE_T)(s->sndSentEnd - s->sndUna);
        if (outstanding >= win) return;
        avail = s->tunToApp.count;
        n = win - (uint32_t)outstanding;
        if (n > avail) n = avail;
        if (n > TS_MSS) n = TS_MSS;
        if (n == 0) return;

        n = ring_peek(&s->tunToApp, outstanding, payload, n);
        if (n == 0) return;
        send_tcp(s, s->sndSentEnd, s->rcvNxt, FL_ACK | FL_PSH, payload, n, NULL, 0);
        s->sndSentEnd += (uint32_t)n;
        if (!s->dataToAppLogged) {
            static LONG dataCount = 0;
            LONG dn = InterlockedIncrement(&dataCount);
            s->dataToAppLogged = TRUE;
            if (dn <= 5 || dn % 25 == 0)
                logw(L"TUN: данные от %u.%u.%u.%u:%u пошли приложению (#%d)",
                     (unsigned)((s->dstIp >> 24) & 0xff), (unsigned)((s->dstIp >> 16) & 0xff),
                     (unsigned)((s->dstIp >> 8) & 0xff), (unsigned)(s->dstIp & 0xff),
                     (unsigned)s->dstPort, (int)dn);
        }
    }
}

/* ---------------- таблица сессий (все операции — из engine-потока) ---------------- */

static Session *find_session(uint32_t appIp, uint16_t appPort, uint32_t dstIp, uint16_t dstPort) {
    int i;
    for (i = 0; i < TS_SESSION_MAX; ++i) {
        Session *s = &g_sessions[i];
        if (s->inUse && s->appIp == appIp && s->appPort == appPort &&
            s->dstIp == dstIp && s->dstPort == dstPort)
            return s;
    }
    return NULL;
}

static void destroy_session(Session *s) {
    if (s->worker) {
        CloseHandle(s->worker);
        s->worker = NULL;
    }
    ring_free(&s->appToTun);
    ring_free(&s->tunToApp);
    DeleteCriticalSection(&s->cs);
    memset(s, 0, sizeof(*s));
}

static Session *find_slot_for_new(void) {
    int i;
    Session *oldestKilling = NULL;
    for (i = 0; i < TS_SESSION_MAX; ++i) {
        Session *s = &g_sessions[i];
        if (!s->inUse) return s;
        if (s->state == ST_KILLING) {
            if (!oldestKilling || s->lastActivity < oldestKilling->lastActivity)
                oldestKilling = s;
        }
    }
    if (oldestKilling) {
        oldestKilling->quit = 1;
        if (oldestKilling->worker)
            WaitForSingleObject(oldestKilling->worker, 1500);
        destroy_session(oldestKilling);
        return oldestKilling;
    }
    return NULL;
}

static void reap_killed(void) {
    int i;
    for (i = 0; i < TS_SESSION_MAX; ++i) {
        Session *s = &g_sessions[i];
        if (s->inUse && s->state == ST_KILLING &&
            (s->worker == NULL || WaitForSingleObject(s->worker, 0) == WAIT_OBJECT_0)) {
            destroy_session(s);
        }
    }
}

/* ---------------- worker: dial + reader/writer ---------------- */

static unsigned __stdcall session_worker(void *arg) {
    Session *s = (Session *)arg;
    wchar_t derr[192], werr[192];
    char host[64];
    wchar_t wchost[96], wcvps[288];
    BYTE buf[4096];

    ip_to_str(s->dstIp, host, sizeof(host));

    if (s->quit) {
        EnterCriticalSection(&s->cs);
        s->state = ST_KILLING;
        LeaveCriticalSection(&s->cs);
        return 0;
    }

    s->tunnel = sp_dial(&g_srv, host, s->dstPort, derr, 192);

    EnterCriticalSection(&s->cs);
    if (s->quit) {
        s->state = ST_KILLING;
        LeaveCriticalSection(&s->cs);
        if (s->tunnel != INVALID_SOCKET) closesocket(s->tunnel);
        s->tunnel = INVALID_SOCKET;
        s->tunnelReady = 3;
        return 0;
    }
    if (s->tunnel == INVALID_SOCKET) {
        s->tunnelReady = 2;
        s->state = ST_KILLING;
        LeaveCriticalSection(&s->cs);
        utf8_to_utf16(host, wchost, 96);
        logw(L"Tunnel to %s:%u FAILED: %s", wchost, (unsigned)s->dstPort, derr);
        /* RST приложению, чтобы соединение не висело */
        send_tcp(s, s->sndSentEnd, s->rcvNxt, FL_RST | FL_ACK, NULL, 0, NULL, 0);
        return 0;
    }
    s->tunnelReady = 1;
    utf8_to_utf16(host, wchost, 96);
    utf8_to_utf16(g_srvIp, wcvps, 288);
    logw(L"Tunnel established to %s:%u via %s:%u",
         wchost, (unsigned)s->dstPort, wcvps, (unsigned)g_srv.serverPort);
    LeaveCriticalSection(&s->cs);

    for (;;) {
        fd_set rfds;
        struct timeval tv;
        int ready, n;

        if (s->quit) break;

        FD_ZERO(&rfds);
        FD_SET(s->tunnel, &rfds);
        tv.tv_sec = 0;
        tv.tv_usec = 50000; /* 50 мс — приём и запись app-данных идут в одном цикле */
        ready = select((int)s->tunnel + 1, &rfds, NULL, NULL, &tv);
        if (ready == SOCKET_ERROR) {
            if (WSAGetLastError() == WSAEINTR) continue;
            break;
        }

        /* tunnel -> app */
        if (ready > 0) {
            n = recv(s->tunnel, (char *)buf, sizeof(buf), 0);
            if (n > 0) {
                SIZE_T need = (SIZE_T)n;
                sp_xor(buf, n, g_srv.xorKey);
                /* ждём место в кольце (освобождается по ACK приложения) */
                for (;;) {
                    SIZE_T space;
                    int done = 0;
                    EnterCriticalSection(&s->cs);
                    space = ring_space(&s->tunToApp);
                    if (space >= need || s->state == ST_KILLING || s->quit) {
                        if (space >= need) ring_push(&s->tunToApp, buf, need);
                        done = 1;
                    }
                    LeaveCriticalSection(&s->cs);
                    if (done || s->quit) break;
                    Sleep(15);
                }
                EnterCriticalSection(&s->cs);
                if (s->state != ST_KILLING) {
                    s->lastActivity = GetTickCount64();
                    flush_tx_locked(s);
                }
                LeaveCriticalSection(&s->cs);
            } else {
                if (n == 0) {
                    /* EOF туннеля. Перед FIN приложению ОБЯЗАТЕЛЬНО выгружаем
                     * остаток кольца: сервер часто закрывает соединение сразу
                     * после ответа (Connection: close), и без этого ответа
                     * приложение получало FIN вместо тела — бесконечные
                     * ретраи и «пропала сеть» при живых туннелях. */
                    ULONGLONG drainStart = GetTickCount64();
                    int doFin = 0;
                    for (;;) {
                        int drained;
                        EnterCriticalSection(&s->cs);
                        drained = (s->quit || s->state == ST_KILLING ||
                                   (s->tunToApp.count == 0 && s->sndUna == s->sndSentEnd));
                        if (!drained) flush_tx_locked(s);
                        LeaveCriticalSection(&s->cs);
                        if (drained || GetTickCount64() - drainStart > 5000) break;
                        Sleep(20);
                    }
                    EnterCriticalSection(&s->cs);
                    if (s->state != ST_KILLING && !s->finSentToApp) {
                        s->finSentToApp = TRUE;
                        doFin = 1;
                    }
                    LeaveCriticalSection(&s->cs);
                    if (doFin) {
                        send_tcp(s, s->sndSentEnd, s->rcvNxt, FL_FIN | FL_ACK, NULL, 0, NULL, 0);
                        EnterCriticalSection(&s->cs);
                        s->sndSentEnd++;
                        LeaveCriticalSection(&s->cs);
                    }
                } else {
                    int err = WSAGetLastError();
                    if (err == WSAEINTR || err == WSAEINPROGRESS) continue;
                    EnterCriticalSection(&s->cs);
                    if (s->state != ST_KILLING && !s->finSentToApp) {
                        s->finSentToApp = TRUE;
                        sp_format_wsa_error(err, werr, 192);
                        logw(L"Tunnel to %s:%u error: %s", wchost, (unsigned)s->dstPort, werr);
                        LeaveCriticalSection(&s->cs);
                        send_tcp(s, s->sndSentEnd, s->rcvNxt, FL_RST | FL_ACK, NULL, 0, NULL, 0);
                    } else {
                        LeaveCriticalSection(&s->cs);
                    }
                }
                break;
            }
        }

        /* app -> tunnel */
        for (;;) {
            SIZE_T n2;
            BYTE xorbuf[4096];
            EnterCriticalSection(&s->cs);
            n2 = ring_peek(&s->appToTun, 0, xorbuf, sizeof(xorbuf));
            if (n2 > 0) {
                ring_pop_front(&s->appToTun, n2);
                s->lastActivity = GetTickCount64();
            }
            LeaveCriticalSection(&s->cs);
            if (n2 == 0) break;
            sp_xor(xorbuf, (int)n2, g_srv.xorKey);
            if (guaranteed_send(s->tunnel, xorbuf, (int)n2) != 0) {
                s->quit = 1;
                break;
            }
        }
    }

    /* завершение worker'а */
    if (s->tunnel != INVALID_SOCKET) {
        closesocket(s->tunnel);
        s->tunnel = INVALID_SOCKET;
    }
    EnterCriticalSection(&s->cs);
    s->tunnelReady = 3;
    s->state = ST_KILLING;
    s->quit = 1;
    LeaveCriticalSection(&s->cs);
    return 0;
}

/* ---------------- создание сессии (SYN) ---------------- */

static void send_bogus_rst(uint32_t appIp, uint32_t dstIp, uint16_t appPort, uint16_t dstPort,
                           uint32_t rstSeq, uint32_t rstAck) {
    Session tmp;
    memset(&tmp, 0, sizeof(tmp));
    InitializeCriticalSection(&tmp.cs);
    tmp.appIp = appIp; tmp.dstIp = dstIp;
    tmp.appPort = appPort; tmp.dstPort = dstPort;
    tmp.rcvNxt = rstAck;
    tmp.sndSentEnd = rstSeq;
    if (ring_init(&tmp.appToTun, 4096) == 0) {
        send_tcp(&tmp, rstSeq, rstAck, FL_RST | FL_ACK, NULL, 0, NULL, 0);
        ring_free(&tmp.appToTun);
    }
    DeleteCriticalSection(&tmp.cs);
}

static void start_session(const BYTE *ip, const BYTE *tc) {
    Session *s;
    uint32_t appIp = be32(ip + 12);
    uint32_t dstIp = be32(ip + 16);
    uint16_t appPort = be16(tc + 0);
    uint16_t dstPort = be16(tc + 2);
    uint32_t synSeq = be32(tc + 4);
    uint32_t iss;
    BYTE opt[4];
    unsigned tid;

    /* антипетля: туннель не должен заворачивать сам себя */
    if (g_blockPort != 0 && dstIp == g_blockIp && dstPort == g_blockPort) {
        ULONGLONG now = GetTickCount64();
        if (now - g_blockLog > 30000) {
            g_blockLog = now;
            logw(L"TUN: соединение на сам VPS попало в TUN (исключающий маршрут не сработал?) — отбито");
        }
        send_bogus_rst(appIp, dstIp, appPort, dstPort, 0, synSeq);
        return;
    }

    s = find_slot_for_new();
    if (!s) {
        static ULONGLONG lastLog = 0;
        ULONGLONG now = GetTickCount64();
        if (now - lastLog > 30000) {
            lastLog = now;
            logw(L"TUN: слишком много одновременных соединений — новое отклонено");
        }
        send_bogus_rst(appIp, dstIp, appPort, dstPort, 0, synSeq);
        return;
    }

    memset(s, 0, sizeof(*s));
    InitializeCriticalSection(&s->cs);
    if (ring_init(&s->appToTun, TS_APP_RING_CAP) != 0 ||
        ring_init(&s->tunToApp, TS_TUN_RING_CAP) != 0) {
        ring_free(&s->appToTun);
        DeleteCriticalSection(&s->cs);
        memset(s, 0, sizeof(*s));
        return;
    }
    s->inUse = 1;
    s->appIp = appIp; s->dstIp = dstIp;
    s->appPort = appPort; s->dstPort = dstPort;
    s->state = ST_SYNRCVD;
    s->tunnel = INVALID_SOCKET;
    iss = (uint32_t)(GetTickCount64() * 2654435761ull +
                     (uint64_t)InterlockedIncrement(&g_isnMix) * 40503ull);
    s->iss = iss;
    s->sndUna = iss + 1;
    s->sndSentEnd = iss + 1;
    s->peerWin = 0;
    s->rcvNxt = synSeq + 1;
    s->lastActivity = GetTickCount64();

    /* SYN-ACK: seq=iss, ack=rcvNxt, опция MSS */
    opt[0] = 2; opt[1] = 4; put_be16(opt + 2, TS_MSS);
    send_tcp(s, iss, s->rcvNxt, FL_SYN | FL_ACK, NULL, 0, opt, sizeof(opt));

    s->worker = (HANDLE)_beginthreadex(NULL, 131072, session_worker, s, 0, &tid);
    if (!s->worker) {
        s->state = ST_KILLING;
        s->quit = 1;
    }
}

/* ---------------- публичный вход: входящий TCP-пакет из TUN ---------------- */

void tstack_packet_tcp(const BYTE *pkt, SIZE_T len) {
    const BYTE *ip = pkt;
    const BYTE *tc;
    SIZE_T ipHl, ipTotal, tcHl, payloadOff, payloadLen;
    uint32_t appIp, dstIp, segSeq, segAck;
    uint16_t appPort, dstPort, segWin;
    BYTE flags;
    Session *s;

    if (len < 20 || (ip[0] >> 4) != 4) return;
    ipHl = (SIZE_T)(ip[0] & 0x0F) * 4;
    if (ipHl < 20 || len < ipHl) return;
    ipTotal = be16(ip + 2);
    if (ipTotal > len) ipTotal = len;
    /* Фрагменты не поддерживаем: MF=1 или offset!=0. ВНИМАНИЕ: DF — НЕ фрагмент!
     * Windows ставит DF на ВСЕ обычные пакеты, проверка «be16(ip+6)!=0» без маски
     * битов флагов дропала их все — сеть полностью пропадала в TUN-режиме. */
    {
        uint16_t frag = be16(ip + 6); /* биты: b14=DF, b13=MF, b12..0=offset */
        if ((frag & 0x2000) != 0 || (frag & 0x1FFF) != 0) return;
    }
    if (ipTotal < ipHl + 20) return;

    tc = ip + ipHl;
    tcHl = (SIZE_T)(tc[12] >> 4) * 4;
    if (tcHl < 20 || ipTotal < ipHl + tcHl) return;

    payloadOff = ipHl + tcHl;
    payloadLen = ipTotal - payloadOff;
    appIp = be32(ip + 12);
    dstIp = be32(ip + 16);
    appPort = be16(tc + 0);
    dstPort = be16(tc + 2);
    segSeq = be32(tc + 4);
    segAck = be32(tc + 8);
    segWin = be16(tc + 14);
    flags = tc[13];

    /* ВНИМАНИЕ: адрес назначения здесь — РЕАЛЬНАЯ цель подключения (135.236.x.x),
     * а не адрес адаптера: ОС шлёт в TUN весь маршрутизируемый трафик как есть,
     * а стек отвечает от имени цели («masking»). Фильтр «dst != адрес адаптера ->
     * дроп» убивал все SYN разом (проверено сборкой r6 — не прошло ни одно
     * рукопожатие). Никакой фильтрации по dst здесь быть не должно. */
    s = find_session(appIp, appPort, dstIp, dstPort);
    if (!s) {
        if ((flags & FL_SYN) && !(flags & FL_ACK)) {
            static LONG synCount = 0;
            LONG n = InterlockedIncrement(&synCount);
            if (n <= 5 || n % 25 == 0) {
                char hs[48];
                wchar_t whs[96];
                ip_to_str(dstIp, hs, sizeof(hs));
                utf8_to_utf16(hs, whs, 96);
                logw(L"TUN: SYN от приложения -> %s:%u, сессий всего: %d",
                     whs, (unsigned)dstPort, (int)n);
            }
            start_session(ip, tc);
        } else if (!(flags & FL_RST)) {
            /* мусор без сессии -> RST, чтобы приложение не висело */
            uint32_t ackVal = segSeq + (uint32_t)payloadLen +
                              ((flags & FL_SYN) ? 1u : 0u) + ((flags & FL_FIN) ? 1u : 0u);
            send_bogus_rst(appIp, dstIp, appPort, dstPort, segAck, ackVal);
        }
        return;
    }

    EnterCriticalSection(&s->cs);
    s->lastActivity = GetTickCount64();

    if (flags & FL_RST) {
        s->state = ST_KILLING;
        s->quit = 1;
        LeaveCriticalSection(&s->cs);
        return;
    }

    if ((flags & FL_SYN) && !(flags & FL_ACK) && s->state != ST_KILLING) {
        /* ретрансмит SYN (наш SYN-ACK, видимо, не дошёл) — повторяем SYN-ACK */
        BYTE opt[4];
        opt[0] = 2; opt[1] = 4; put_be16(opt + 2, TS_MSS);
        s->rcvNxt = segSeq + 1;
        LeaveCriticalSection(&s->cs);
        send_tcp(s, s->iss, s->rcvNxt, FL_SYN | FL_ACK, NULL, 0, opt, sizeof(opt));
        EnterCriticalSection(&s->cs);
    }

    if (flags & FL_ACK) {
        s->peerWin = segWin;
        if (s->state == ST_SYNRCVD && seq_ge(segAck, s->sndSentEnd)) {
            static LONG estabCount = 0;
            LONG n = InterlockedIncrement(&estabCount);
            s->state = ST_ESTAB;
            if (n <= 5 || n % 25 == 0)
                logw(L"TUN: рукопожатие TCP завершено -> %u.%u.%u.%u:%u (#%d)",
                     (unsigned)((s->dstIp >> 24) & 0xff), (unsigned)((s->dstIp >> 16) & 0xff),
                     (unsigned)((s->dstIp >> 8) & 0xff), (unsigned)(s->dstIp & 0xff),
                     (unsigned)s->dstPort, (int)n);
        }
        if (seq_gt(segAck, s->sndUna) && !seq_gt(segAck, s->sndSentEnd)) {
            SIZE_T adv = (SIZE_T)(segAck - s->sndUna);
            ring_pop_front(&s->tunToApp, adv);
            s->sndUna = segAck;
            flush_tx_locked(s);
        } else if (segAck == s->sndUna && s->sndSentEnd > s->sndUna && segWin > 0) {
            /* дубликат ACK или открытие окна: часть данных, видимо, не дошла до стека
             * приложения (переполнение его буфера) — ретрансмит от sndUna */
            s->sndSentEnd = s->sndUna;
            flush_tx_locked(s);
        }
    }

    if (payloadLen > 0 && (s->state == ST_ESTAB || s->state == ST_FIN_APP)) {
        if (ring_space(&s->appToTun) >= payloadLen) {
            ring_push(&s->appToTun, ip + payloadOff, payloadLen);
            s->rcvNxt += (uint32_t)payloadLen;
        }
        /* иначе молча дропаем и не продвигаем rcvNxt — ОС приложения ретрансмитит */
    }

    if ((flags & FL_FIN) && s->state != ST_FIN_APP && s->state != ST_KILLING) {
        s->state = ST_FIN_APP;
        s->rcvNxt += 1;
        if (s->tunnelReady == 1 && !s->wroteFinToTunnel) {
            s->wroteFinToTunnel = TRUE;
            shutdown(s->tunnel, SD_SEND);
        }
        /* shutdown() на уже закрытом worker'ом сокете — no-op, FIN в туннель
         * не уйдёт; не страшно: closesocket() worker'а уже закрыл сторону */
    }

    if (s->state != ST_KILLING) {
        LeaveCriticalSection(&s->cs);
        send_tcp(s, s->sndSentEnd, s->rcvNxt, FL_ACK, NULL, 0, NULL, 0);
        EnterCriticalSection(&s->cs);
        /* после ACK/данных могла измениться обстановка — ещё раз попробуем выслать хвост */
        flush_tx_locked(s);
        /* туннель закрыт worker'ом и всё отдано приложению — допишем наш FIN
         * (случай: FIN приложения раньше, чем worker закончил отдачу) */
        if (s->state == ST_FIN_APP && s->tunnelReady == 3 &&
            s->tunToApp.count == 0 && s->sndUna == s->sndSentEnd && !s->finSentToApp) {
            s->finSentToApp = TRUE;
            LeaveCriticalSection(&s->cs);
            send_tcp(s, s->sndSentEnd, s->rcvNxt, FL_FIN | FL_ACK, NULL, 0, NULL, 0);
            EnterCriticalSection(&s->cs);
            s->sndSentEnd++;
        }
    }
    LeaveCriticalSection(&s->cs);
}

/* ---------------- tick / stop / init ---------------- */

void tstack_tick(void) {
    ULONGLONG now = GetTickCount64();
    int i;
    for (i = 0; i < TS_SESSION_MAX; ++i) {
        Session *s = &g_sessions[i];
        if (s->inUse && s->state != ST_KILLING && now - s->lastActivity > TS_IDLE_MS) {
            logw(L"TUN: сессия к порту %u простаивала >5 мин, закрываю",
                 (unsigned)s->dstPort);
            s->state = ST_KILLING;
            s->quit = 1;
        }
    }
    reap_killed();
}

void tstack_stop(void) {
    int i;
    for (i = 0; i < TS_SESSION_MAX; ++i) {
        Session *s = &g_sessions[i];
        if (s->inUse) {
            s->state = ST_KILLING;
            s->quit = 1;
        }
    }
    for (i = 0; i < TS_SESSION_MAX; ++i) {
        Session *s = &g_sessions[i];
        if (!s->inUse) continue;
        if (s->worker) {
            WaitForSingleObject(s->worker, 2000);
        }
        destroy_session(s);
    }
}

void tstack_init(TunSendIPv4 sendFn, void *ctx, uint32_t ourIpHostOrder, const Profile *p) {
    memset(g_sessions, 0, sizeof(g_sessions));
    g_sendFn = sendFn;
    g_sendCtx = ctx;
    g_ourIp = ourIpHostOrder;
    strncpy(g_srvIp, p->serverIp, sizeof(g_srvIp) - 1);
    g_srvIp[sizeof(g_srvIp) - 1] = '\0';
    strncpy(g_srvPwd, p->password, sizeof(g_srvPwd) - 1);
    g_srvPwd[sizeof(g_srvPwd) - 1] = '\0';
    g_srv.serverIp = g_srvIp;
    g_srv.serverPort = p->serverPort;
    g_srv.xorKey = p->xorByte;
    g_srv.password = g_srvPwd;
}

void tstack_block_target(uint32_t ipHostOrder, uint16_t port) {
    g_blockIp = ipHostOrder;
    g_blockPort = port;
}
