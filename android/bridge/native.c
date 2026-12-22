#include "native.h"

#include <android/log.h>

#define BRIDGE_LOG_TAG "SimpleProxyBridge"

static protect_fn_t g_protect_fn = NULL;

/*
 * Called from simpleproxy_vpn.c at engine start with the address of
 * wrapper_protect. The pointer is stored here (C side only) and never
 * converted to a Go func value.
 */
void setProtectCallback(protect_fn_t fn) {
    g_protect_fn = fn;
}

/*
 * Invoked from Go via cgo before every connect() to the VPS.
 * Returns 1 on success, 0 on failure (or if no callback was registered).
 */
int goBridgeProtect(int fd) {
    if (g_protect_fn == NULL) {
        __android_log_print(ANDROID_LOG_ERROR, BRIDGE_LOG_TAG,
                            "protect callback not registered");
        return 0;
    }
    return g_protect_fn(fd);
}

/*
 * Direct logcat output: level 0 = INFO, 1 = ERROR.
 */
void goBridgeLog(int level, const char *msg) {
    __android_log_print(level ? ANDROID_LOG_ERROR : ANDROID_LOG_INFO,
                        BRIDGE_LOG_TAG, "%s", msg);
}