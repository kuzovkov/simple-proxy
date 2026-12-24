/*
 * log.h — потокобезопасный лог движка.
 * Строки хранятся в кольцевом буфере с монотонной последовательностью,
 * GUI забирает новые строки через log_fetch() по таймеру.
 */
#ifndef SP_LOG_H
#define SP_LOG_H

#include <windows.h>
#include <stddef.h>

void log_init(BOOL toConsole);
void log_deinit(void);

/* wide-форматированный лог: logw(L"Tunnel to %s:%u OK", ...) */
void logw(const wchar_t *fmt, ...);

/* Забрать строки с номером > *pSeq; пишет их в out (каждой строке — своя строка),
 * обновляет *pSeq. Возвращает число записанных строк. */
size_t log_fetch(unsigned long long *pSeq, wchar_t *out, size_t outChars);

#endif /* SP_LOG_H */
