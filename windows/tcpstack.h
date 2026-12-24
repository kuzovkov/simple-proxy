/*
 * tcpstack.h — минимальный пользовательский TCP-стек поверх TUN-устройства.
 *
 * Допущения: пакеты, записанные в Wintun, доставляются локальному стеку ОС
 * надёжно и по порядку (виртуальное устройство). Поэтому таймеры ретрансмита
 * не нужны: ретрансмит выполняется на события (дубликаты ACK, открытие окна),
 * а поток app->tunnel управляется окнами приёма (не ACK-аем, когда буфер полон).
 *
 * TCP-сессии из TUN оборачиваются в XOR-туннель simple-proxy (цель = IP назначения).
 * Сервер TCP-only, поэтому UDP/ICMP сюда не попадают (см. tun.c).
 */
#ifndef SP_TCPSTACK_H
#define SP_TCPSTACK_H

#include <windows.h>
#include <stdint.h>
#include "profile.h"

typedef void (*TunSendIPv4)(const BYTE *pkt, SIZE_T len, void *ctx);

/* ourIpHostOrder — IPv4-адрес TUN-адаптера (host order). p — копия профиля движка. */
void tstack_init(TunSendIPv4 sendFn, void *ctx, uint32_t ourIpHostOrder, const Profile *p);

/* Обработать входящий IPv4-пакет с протоколом TCP. */
void tstack_packet_tcp(const BYTE *ipPkt, SIZE_T len);

/* Защитный блок: соединения на этот IP:port (VPS) из TUN отбрасывать (антипетля). */
void tstack_block_target(uint32_t ipHostOrder, uint16_t port);

/* Периодическая уборка простаивающих сессий (каждую секунду). */
void tstack_tick(void);

/* Остановить все сессии и потоки. */
void tstack_stop(void);

#endif /* SP_TCPSTACK_H */
