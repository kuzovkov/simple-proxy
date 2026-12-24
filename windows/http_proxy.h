/*
 * http_proxy.h — локальный HTTP CONNECT-прокси (bind 127.0.0.1:local_port),
 * прокидывает CONNECT в simple-proxy.
 */
#ifndef SP_HTTP_PROXY_H
#define SP_HTTP_PROXY_H

#include <windows.h>
#include "profile.h"

int http_proxy_start(const Profile *p, wchar_t *err, size_t errc);
void http_proxy_stop(void);

#endif /* SP_HTTP_PROXY_H */
