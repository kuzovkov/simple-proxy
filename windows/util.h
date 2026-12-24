/*
 * util.h — мелкие утилиты для simpleproxy_win:
 * конвертация UTF-8 <-> UTF-16, каталоги приложения, форматирование ошибок Winsock.
 */
#ifndef SP_UTIL_H
#define SP_UTIL_H

#include <windows.h>
#include <stddef.h>

/* UTF-8 (для JSON/сети) <-> UTF-16 (для Win32 API). Возвращает 0 при успехе. */
int utf8_to_utf16(const char *src, wchar_t *dst, size_t dstChars);
int utf16_to_utf8(const wchar_t *src, char *dst, size_t dstBytes);

/* Каталог %LOCALAPPDATA%\SimpleProxyWin (создаёт при необходимости). */
/* Возвращает 0 при успехе. */
int sp_appdata_dir(wchar_t *out, size_t outChars);

/* Полный путь к файлу внутри каталога приложения (%LOCALAPPDATA%\SimpleProxyWin\name). */
int sp_appdata_file(const wchar_t *name, wchar_t *out, size_t outChars);

/* Последняя ошибка Winsock в человекочитаемом виде. */
void sp_format_wsa_error(int err, wchar_t *out, size_t outChars);

/* Есть ли права администратора (для TUN-режима). */
BOOL sp_is_admin(void);

#endif /* SP_UTIL_H */
