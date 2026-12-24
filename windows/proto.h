/*
 * proto.h — клиент XOR-туннеля simple-proxy (совместим с proxy_server.c).
 *
 * Протокол (как в proxy_client.c / proxy_server.c / android/bridge/bridge.go):
 *   1. TCP-подключение к server_ip:server_port
 *   2. сервер -> 32 байта challenge
 *   3. клиент -> HMAC-SHA256(password, challenge)
 *   4. клиент -> XOR( [addr_len][host][port BE] )
 *   5. релей: все байты в обе стороны XOR-обфусцированы (это обфускация, не крипто!)
 */
#ifndef SP_PROTO_H
#define SP_PROTO_H

#include <winsock2.h>
#include <ws2tcpip.h>
#include <stdint.h>

#define SP_MAX_HOSTNAME_LEN 255
#define SP_BUFFER_SIZE      4096

typedef struct {
    const char *serverIp;   /* IPv4/IPv6/имя хоста (UTF-8, ASCII) */
    uint16_t serverPort;
    unsigned char xorKey;
    const char *password;
} SpServer;

/* XOR "шифрование" in-place. */
void sp_xor(void *data, int len, unsigned char key);

/* Полностью прочитать len байт (частичные чтения — норма). 0 = успех, -1 = ошибка/закрытие. */
int guaranteed_recv(SOCKET s, void *buf, int len);

/* Полностью записать len байт. 0 = успех, -1 = ошибка. */
int guaranteed_send(SOCKET s, const void *buf, int len);

/*
 * Открыть туннель к targetHost:targetPort через SpServer.
 * Возвращает SOCKET (уже аутентифицированный, заголовок отправлен) или INVALID_SOCKET.
 * err/errc — текст ошибки для лога/статуса (может быть NULL).
 */
SOCKET sp_dial(const SpServer *srv, const char *targetHost, uint16_t targetPort,
               wchar_t *err, size_t errc);

/*
 * Двусторонний релей browser<->tunnel с XOR в сторону tunnel.
 * Возвращается при закрытии любого из сокетов или при stopFlag != 0.
 */
void sp_relay(SOCKET local, SOCKET tunnel, unsigned char xorKey, volatile LONG *stopFlag);

#endif /* SP_PROTO_H */
