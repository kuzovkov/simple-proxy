#include "proto.h"
#include "log.h"
#include "util.h"
#include "../hmac.h"

#include <stdio.h>
#include <string.h>

void sp_xor(void *data, int len, unsigned char key) {
    unsigned char *p = (unsigned char *)data;
    int i;
    for (i = 0; i < len; ++i) p[i] ^= key;
}

int guaranteed_recv(SOCKET s, void *buf, int len) {
    int total = 0;
    while (total < len) {
        int n = recv(s, (char *)buf + total, len - total, 0);
        if (n > 0) {
            total += n;
            continue;
        }
        if (n < 0 && WSAGetLastError() == WSAEINTR) continue;
        return -1; /* 0 — соединение закрыто peers, <0 — ошибка */
    }
    return 0;
}

int guaranteed_send(SOCKET s, const void *buf, int len) {
    int total = 0;
    while (total < len) {
        int n = send(s, (const char *)buf + total, len - total, 0);
        if (n > 0) {
            total += n;
            continue;
        }
        if (n < 0 && WSAGetLastError() == WSAEINTR) continue;
        return -1;
    }
    return 0;
}

static void set_timeouts(SOCKET s, DWORD ms) {
    DWORD t = ms;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&t, sizeof(t));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&t, sizeof(t));
}

SOCKET sp_dial(const SpServer *srv, const char *targetHost, uint16_t targetPort,
               wchar_t *err, size_t errc) {
    struct addrinfo hints;
    struct addrinfo *res = NULL, *ai;
    char portStr[8];
    SOCKET sock = INVALID_SOCKET;
    uint8_t challenge[32];
    uint8_t mac[32];
    char header[1 + SP_MAX_HOSTNAME_LEN + 2];
    int addrLen;
    int rc;

    if (err && errc) err[0] = L'\0';

    if (!srv->serverIp || !*srv->serverIp || !srv->password) {
        if (err && errc) wcscpy_s(err, errc, L"Не задан сервер или пароль");
        return INVALID_SOCKET;
    }
    addrLen = (int)strlen(targetHost);
    if (addrLen < 1 || addrLen > SP_MAX_HOSTNAME_LEN || targetPort == 0) {
        if (err && errc) wcscpy_s(err, errc, L"Некорректная цель туннеля");
        return INVALID_SOCKET;
    }

    _snprintf(portStr, sizeof(portStr), "%u", (unsigned)srv->serverPort);
    portStr[sizeof(portStr) - 1] = '\0';

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    rc = getaddrinfo(srv->serverIp, portStr, &hints, &res);
    if (rc != 0 || !res) {
        wchar_t wtmp[128];
        utf8_to_utf16(srv->serverIp, wtmp, 128);
        if (err && errc)
            _snwprintf(err, errc, L"getaddrinfo(%s) failed: %d", wtmp, rc);
        return INVALID_SOCKET;
    }

    for (ai = res; ai; ai = ai->ai_next) {
        sock = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (sock == INVALID_SOCKET) continue;
        set_timeouts(sock, 15000);
        if (connect(sock, ai->ai_addr, (int)ai->ai_addrlen) == 0) break;
        if (err && errc) {
            int we = WSAGetLastError();
            wchar_t werr[160];
            sp_format_wsa_error(we, werr, 160);
            _snwprintf(err, errc, L"connect to VPS failed: %s", werr);
        }
        closesocket(sock);
        sock = INVALID_SOCKET;
    }
    freeaddrinfo(res);

    if (sock == INVALID_SOCKET) {
        if (err && errc && err[0] == L'\0') wcscpy_s(err, errc, L"Не удалось подключиться к VPS");
        return INVALID_SOCKET;
    }

    /* 1. challenge от сервера */
    if (guaranteed_recv(sock, challenge, 32) != 0) {
        if (err && errc) wcscpy_s(err, errc, L"Сервер не прислал challenge");
        closesocket(sock);
        return INVALID_SOCKET;
    }

    /* 2. HMAC-SHA256(password, challenge) */
    hmac_sha256((const uint8_t *)srv->password, strlen(srv->password), challenge, 32, mac);
    if (guaranteed_send(sock, mac, 32) != 0) {
        if (err && errc) wcscpy_s(err, errc, L"Не удалось отправить HMAC-ответ");
        closesocket(sock);
        return INVALID_SOCKET;
    }

    /* 3. XOR-заголовок цели: [len][host][port BE] */
    {
        uint16_t netPort = htons(targetPort);
        int off = 0;
        header[off++] = (char)(unsigned char)addrLen;
        memcpy(header + off, targetHost, (size_t)addrLen);
        off += addrLen;
        memcpy(header + off, &netPort, 2);
        off += 2;
        sp_xor(header, off, srv->xorKey);
        if (guaranteed_send(sock, header, off) != 0) {
            if (err && errc) wcscpy_s(err, errc, L"Не удалось отправить заголовок цели");
            closesocket(sock);
            return INVALID_SOCKET;
        }
    }

    return sock;
}

void sp_relay(SOCKET local, SOCKET tunnel, unsigned char xorKey, volatile LONG *stopFlag) {
    char buf[SP_BUFFER_SIZE];
    for (;;) {
        fd_set rfds;
        struct timeval tv;
        SOCKET maxSock = (local > tunnel) ? local : tunnel;
        int ready;

        if (stopFlag && *stopFlag) break;

        FD_ZERO(&rfds);
        FD_SET(local, &rfds);
        FD_SET(tunnel, &rfds);
        tv.tv_sec = 1;
        tv.tv_usec = 0;
        ready = select((int)maxSock + 1, &rfds, NULL, NULL, &tv);
        if (ready == SOCKET_ERROR) {
            if (WSAGetLastError() == WSAEINTR) continue;
            break;
        }

        if (FD_ISSET(local, &rfds)) {
            int n = recv(local, buf, sizeof(buf), 0);
            if (n <= 0) break;
            sp_xor(buf, n, xorKey);
            if (guaranteed_send(tunnel, buf, n) != 0) break;
        }
        if (FD_ISSET(tunnel, &rfds)) {
            int n = recv(tunnel, buf, sizeof(buf), 0);
            if (n <= 0) break;
            sp_xor(buf, n, xorKey);
            if (guaranteed_send(local, buf, n) != 0) break;
        }
    }
}
