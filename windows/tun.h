/*
 * tun.h — TUN-режим (Wintun): адаптер, маршрутизация, DNS, откат.
 *
 * - wintun.dll грузится динамически (LoadLibraryW/GetProcAddress);
 * - IP 10.66.0.2/24, MTU 1360, metric адаптера 1, default-маршрут через адаптер;
 * - ОБЯЗАТЕЛЬНЫЙ исключающий маршрут /32 до server_ip через исходный шлюз
 *   (защита от петли маршрутизации самого туннеля);
 * - журнал применённых изменений — %LOCALAPPDATA%\SimpleProxyWin\session.journal;
 *   откат при Stop, при переключении профиля и «осиротевших» изменений прошлой
 *   сессии при следующем запуске (tun_recover_orphans()).
 */
#ifndef SP_TUN_H
#define SP_TUN_H

#include <windows.h>
#include "profile.h"

int tun_start(const Profile *p, wchar_t *err, size_t errc);
void tun_stop(void);

/* Вызывать при старте приложения: откатить незакрытое состояние прошлой сессии. */
void tun_recover_orphans(void);

#endif /* SP_TUN_H */
