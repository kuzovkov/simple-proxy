/*
 * Native helper layer for the Go tun2socks bridge.
 *
 * Compiled once by the go tool (alongside bridge.go) and linked into
 * libsimpleproxy_bridge.so. It exists so C function pointers stay on the
 * C side: casting a C code address to a Go func value is undefined behavior
 * and aborts on Android/arm64. This layer is what replaced the old
 * setLogCallback/setProtectCallback Go-side casts.
 *
 *   - setProtectCallback(): stores the JNI protect trampoline from the
 *     C shim (simpleproxy_vpn.c) in a C global.
 *   - goBridgeProtect(): the only way Go triggers protect, a C trampoline
 *     that calls through the stored pointer (normal C ABI).
 *   - goBridgeLog(): writes straight to logcat via liblog; no JNI, no
 *     callback, no Go-side state.
 */
#ifndef SIMPLEPROXY_BRIDGE_NATIVE_H
#define SIMPLEPROXY_BRIDGE_NATIVE_H

/* Matches the C shim's wrapper_protect: int fn(int fd). */
typedef int (*protect_fn_t)(int);

void setProtectCallback(protect_fn_t fn);
int  goBridgeProtect(int fd);
void goBridgeLog(int level, const char *msg);

#endif /* SIMPLEPROXY_BRIDGE_NATIVE_H */