#include "http_proxy.h"
#include "proto.h"
#include "engine.h"
#include "log.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <process.h>

/*
 * Профиль копируется в структуру движка на время работы.
 * Листенер-поток принимает соединения, каждое обрабатывает свой поток (_beginthreadex).
 */

#define HTTP_MAX_CONNS 128

typedef struct {
    Profile profile;
    volatile LONG stopFlag;
    SOCKET listenSock;
    HANDLE listenerThread;
    volatile LONG activeConns;
} HttpEngine;

static HttpEngine g_http;

typedef struct {
    SOCKET client;
    HttpEngine *eng;
} ConnArg;

static int read_http_headers(SOCKET s, volatile LONG *stopFlag, char *buf, size_t cap) {
    size_t total = 0;
    DWORD t = 8000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&t, sizeof(t));
    for (;;) {
        int n;
        char *endStr;
        if (*stopFlag) return -1;
        if (total + 1 >= cap) return -1; /* заголовок слишком большой */
        n = recv(s, buf + total, (int)(cap - total - 1), 0);
        if (n > 0) {
            total += (size_t)n;
            buf[total] = '\0';
            endStr = strstr(buf, "\r\n\r\n");
            if (endStr) return (int)((endStr + 4) - buf);
            continue;
        }
        if (n < 0 && WSAGetLastError() == WSAEINTR) continue;
        return -1;
    }
}

static unsigned __stdcall conn_thread(void *arg) {
    ConnArg *ca = (ConnArg *)arg;
    HttpEngine *eng = ca->eng;
    SOCKET client = ca->client;
    char req[8192];
    char method[16], hostPort[512];
    char host[SP_MAX_HOSTNAME_LEN + 1];
    unsigned port = 443;
    char *colon;
    SOCKET tunnel;
    wchar_t derr[192];

    free(ca);
    InterlockedIncrement(&eng->activeConns);

    /* читаем до \r\n\r\n, но берём только первую строку */
    if (read_http_headers(client, &eng->stopFlag, req, sizeof(req)) < 0) {
        const char *bad = "HTTP/1.1 400 Bad Request\r\n\r\n";
        send(client, bad, (int)strlen(bad), 0);
        closesocket(client);
        goto done;
    }

    hostPort[0] = '\0';
    if (sscanf(req, "%15s %511s", method, hostPort) != 2 || strcmp(method, "CONNECT") != 0) {
        const char *bad = "HTTP/1.1 400 Bad Request (only CONNECT)\r\n\r\n";
        logw(L"HTTP-прокси: неподдерживаемый запрос (не CONNECT)");
        send(client, bad, (int)strlen(bad), 0);
        closesocket(client);
        goto done;
    }

    colon = strrchr(hostPort, ':');
    if (colon) {
        size_t hlen = (size_t)(colon - hostPort);
        port = (unsigned)atoi(colon + 1);
        if (hlen > SP_MAX_HOSTNAME_LEN) hlen = SP_MAX_HOSTNAME_LEN;
        memcpy(host, hostPort, hlen);
        host[hlen] = '\0';
    } else {
        strncpy(host, hostPort, SP_MAX_HOSTNAME_LEN);
        host[SP_MAX_HOSTNAME_LEN] = '\0';
        port = 443;
    }
    if (port == 0 || port > 65535 || host[0] == '\0') {
        const char *bad = "HTTP/1.1 400 Bad Request\r\n\r\n";
        send(client, bad, (int)strlen(bad), 0);
        closesocket(client);
        goto done;
    }

    tunnel = sp_dial(&(SpServer){eng->profile.serverIp, eng->profile.serverPort,
                                 eng->profile.xorByte, eng->profile.password},
                     host, (uint16_t)port, derr, 192);
    if (tunnel == INVALID_SOCKET) {
        const char *err503 = "HTTP/1.1 503 Service Unavailable\r\n\r\n";
        wchar_t whost[256];
        utf8_to_utf16(host, whost, 256);
        logw(L"Tunnel to %s:%u FAILED: %s", whost, port, derr);
        engine_statusf(L"Error: %s", derr[0] ? derr : L"tunnel failed");
        send(client, err503, (int)strlen(err503), 0);
        closesocket(client);
        goto done;
    }

    {
        const char *ok = "HTTP/1.1 200 Connection Established\r\n\r\n";
        wchar_t whost[256], wvps[256];
        utf8_to_utf16(host, whost, 256);
        utf8_to_utf16(eng->profile.serverIp, wvps, 256);
        send(client, ok, (int)strlen(ok), 0);
        logw(L"Tunnel established to %s:%u via %s:%u", whost, port, wvps,
             (unsigned)eng->profile.serverPort);
        engine_statusf(L"Auth OK — running");
        sp_relay(client, tunnel, eng->profile.xorByte, &eng->stopFlag);
    }
    closesocket(tunnel);
    closesocket(client);

done:
    InterlockedDecrement(&eng->activeConns);
    return 0;
}

static unsigned __stdcall listener_thread(void *arg) {
    HttpEngine *eng = (HttpEngine *)arg;
    for (;;) {
        SOCKET client;
        ConnArg *ca;
        unsigned tid;
        HANDLE th;

        if (eng->stopFlag) break;
        client = accept(eng->listenSock, NULL, NULL);
        if (client == INVALID_SOCKET) {
            int e = WSAGetLastError();
            if (eng->stopFlag) break;
            if (e == WSAEINTR || e == WSAECONNRESET || e == WSAENOTSOCK ||
                e == WSAEINVAL) continue;
            Sleep(20);
            continue;
        }
        if (eng->activeConns >= HTTP_MAX_CONNS) {
            const char *busy = "HTTP/1.1 503 Service Unavailable\r\n\r\n";
            send(client, busy, (int)strlen(busy), 0);
            closesocket(client);
            continue;
        }
        ca = (ConnArg *)malloc(sizeof(ConnArg));
        if (!ca) {
            closesocket(client);
            continue;
        }
        ca->client = client;
        ca->eng = eng;
        th = (HANDLE)_beginthreadex(NULL, 65536, conn_thread, ca, 0, &tid);
        if (!th) {
            free(ca);
            closesocket(client);
        } else {
            CloseHandle(th);
        }
    }
    return 0;
}

int http_proxy_start(const Profile *p, wchar_t *err, size_t errc) {
    HttpEngine *eng = &g_http;
    struct sockaddr_in a;
    int opt = 1;
    unsigned tid;

    memset(eng, 0, sizeof(*eng));
    eng->profile = *p;
    eng->listenSock = INVALID_SOCKET;
    InterlockedExchange(&eng->stopFlag, 0);

    eng->listenSock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (eng->listenSock == INVALID_SOCKET) {
        if (err && errc) wcscpy_s(err, errc, L"socket() failed");
        return -1;
    }
    setsockopt(eng->listenSock, SOL_SOCKET, SO_REUSEADDR, (const char *)&opt, sizeof(opt));
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(0x7F000001u); /* 127.0.0.1 */
    a.sin_port = htons(p->localPort);
    if (bind(eng->listenSock, (struct sockaddr *)&a, sizeof(a)) == SOCKET_ERROR) {
        wchar_t werr[160];
        sp_format_wsa_error(WSAGetLastError(), werr, 160);
        if (err && errc) _snwprintf(err, errc, L"bind 127.0.0.1:%u failed: %s",
                                    (unsigned)p->localPort, werr);
        closesocket(eng->listenSock);
        eng->listenSock = INVALID_SOCKET;
        return -1;
    }
    if (listen(eng->listenSock, 32) == SOCKET_ERROR) {
        if (err && errc) wcscpy_s(err, errc, L"listen() failed");
        closesocket(eng->listenSock);
        eng->listenSock = INVALID_SOCKET;
        return -1;
    }

    eng->listenerThread = (HANDLE)_beginthreadex(NULL, 32768, listener_thread, eng, 0, &tid);
    if (!eng->listenerThread) {
        if (err && errc) wcscpy_s(err, errc, L"_beginthreadex failed");
        closesocket(eng->listenSock);
        eng->listenSock = INVALID_SOCKET;
        return -1;
    }

    logw(L"HTTP CONNECT proxy listening on 127.0.0.1:%u", (unsigned)p->localPort);
    return 0;
}

void http_proxy_stop(void) {
    HttpEngine *eng = &g_http;
    int waited = 0;

    InterlockedExchange(&eng->stopFlag, 1);
    if (eng->listenSock != INVALID_SOCKET) {
        /* accept() разблокируется с ошибкой */
        closesocket(eng->listenSock);
        eng->listenSock = INVALID_SOCKET;
    }
    if (eng->listenerThread) {
        WaitForSingleObject(eng->listenerThread, 3000);
        CloseHandle(eng->listenerThread);
        eng->listenerThread = NULL;
    }
    /* активные релей-потоки завершатся сами (stopFlag + закрытые сокеты выше их не касаются,
     * но sp_relay проверяет stopFlag каждую секунду) */
    while (InterlockedCompareExchange(&eng->activeConns, 0, 0) > 0 && waited < 3000) {
        Sleep(50);
        waited += 50;
    }
}
