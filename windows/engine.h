/*
 * engine.h — диспетчер запущенного профиля: HTTP-режим или TUN-режим.
 * Одновременно может работать только один профиль; engine_start() для другого
 * профиля сначала корректно останавливает текущий (эквивалент Stop).
 */
#ifndef SP_ENGINE_H
#define SP_ENGINE_H

#include <windows.h>
#include "profile.h"

/* 0 = запущен, -1 = ошибка (текст в err + в статусе). */
int engine_start(const Profile *p, wchar_t *err, size_t errc);

/* Полная остановка: сокеты, потоки, откат маршрутов/DNS/адаптера. */
void engine_stop(void);

BOOL engine_is_running(void);

/* id запущенного профиля (UTF-8) или "" — потокобезопасно, возвращает внутренний буфер. */
const char *engine_running_id(void);

/* Текущий статус для строки состояния ("Stopped", "Running ...", "Error: ..."). */
const wchar_t *engine_status(void);

/* Установить статус из модулей движка. */
void engine_statusf(const wchar_t *fmt, ...);

void engine_init(void);

#endif /* SP_ENGINE_H */
