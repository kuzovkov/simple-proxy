// SimpleProxyVPN native engine — JNI shim over the Go tun2socks bridge.
//
// The heavy lifting (real TCP/IP stack + XOR tunnel dialing) lives in the Go
// c-shared library `libsimpleproxy_bridge.so` (see android/bridge/bridge.go),
// which embeds tun2socks' gVisor netstack. This file only:
//
//   1. Keeps the JVM + service object refs for the protect callback.
//   2. Registers wrapper_protect with the Go bridge via setProtectCallback().
//      The function pointer stays on the C side (stored in a C global inside
//      the bridge and invoked through a C trampoline) — it is NEVER cast to
//      a Go func value, which is what used to SIGABRT on arm64.
//      Logging no longer needs a callback: the Go bridge writes to logcat
//      directly via __android_log_print.
//   3. Implements the JNI entry points used by SimpleProxyVpnService.kt:
//        startNativeEngine(tunFd, serverIp, port, password, xorKey)
//        stopNativeEngine()
//
// Wire protocol (unchanged, identical to proxy_client.c / proxy_server.c):
//   server sends 32-byte challenge -> client replies HMAC-SHA256(password, ch)
//   -> client sends XOR'd [len:1][host:L][port:2 BE] header -> XOR relay.
// All of that is implemented in Go now; this shim just ferries config and fds.

#include <jni.h>
#include <android/log.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <pthread.h>

#define LOG_TAG "SimpleProxyVPN"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO,  LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

// MTU configured by the VpnService.Builder (SimpleProxyVpnService.kt).
#define VPN_MTU 1360

// --- Bridge (Go c-shared) exported symbols -------------------------------
// setProtectCallback is defined in the bridge's C helper TU (bridge/native.c);
// it stores the pointer in a C global. Signature: int fn(int fd).
extern void setProtectCallback(int (*fn)(int));
extern void setTunnelConfig(char *serverIP, int port, char *password,
                            unsigned char xorKey);
extern int  StartEngine(int tunFd, int mtu);
extern void StopEngine(void);

// --- Shared JVM / service state ------------------------------------------
static JavaVM   *g_jvm = NULL;
static jobject   g_service = NULL;          // global ref to the VpnService
static jmethodID g_protect_method = NULL;   // VpnService.protect(I)Z

// Forward declaration for the protect wrapper (defined below)
static int wrapper_protect(int fd);

// ---------------------------------------------------------------------------
// C trampoline: Go -> protectSocket(fd): boolean  (on the VpnService object)
// Attaches the calling (Go) thread to the JVM if needed, invokes
// protectSocket, then detaches. Returns JNI_TRUE/JNI_FALSE.
// ---------------------------------------------------------------------------
static JNIEXPORT jboolean JNICALL
c_protect_socket(JNIEnv *env, jobject thiz, jint fd) {
    (void)env;
    (void)thiz;
    jboolean result = JNI_FALSE;

    JNIEnv *e = NULL;
    int attached = 0;
    if (g_jvm == NULL) {
        LOGE("c_protect_socket: JVM not initialized");
        return JNI_FALSE;
    }

    jint rc = (*g_jvm)->GetEnv(g_jvm, (void **)&e, JNI_VERSION_1_6);
    if (rc == JNI_EDETACHED) {
        if ((*g_jvm)->AttachCurrentThread(g_jvm, &e, NULL) != JNI_OK) {
            LOGE("c_protect_socket: AttachCurrentThread failed");
            return JNI_FALSE;
        }
        attached = 1;
    } else if (rc != JNI_OK) {
        LOGE("c_protect_socket: GetEnv failed rc=%d", rc);
        return JNI_FALSE;
    }

    if (g_service != NULL && g_protect_method != NULL) {
        jboolean r = (*e)->CallBooleanMethod(e, g_service, g_protect_method,
                                             (jint)fd);
        result = r;
        LOGI("protect(fd=%d) -> %s", (int)fd, r ? "true" : "false");
    } else {
        LOGE("c_protect_socket: service/method not set");
    }

    if (attached) {
        (*g_jvm)->DetachCurrentThread(g_jvm);
    }
    return result;
}

// ---------------------------------------------------------------------------
// C trampoline: Go -> log(level, msg). level: 0=INFO, 1=ERROR.
// ---------------------------------------------------------------------------
static JNIEXPORT void JNICALL
c_log(JNIEnv *env, jobject thiz, jint level, jstring msg) {
    (void)env;
    (void)thiz;
    if (msg == NULL) return;
    const char *s = (*env)->GetStringUTFChars(env, msg, NULL);
    if (s == NULL) return;
    if (level == 1) {
        LOGE("%s", s);
    } else {
        LOGI("%s", s);
    }
    (*env)->ReleaseStringUTFChars(env, msg, s);
}

// ---------------------------------------------------------------------------
// Wrapper function registered with the Go bridge via setProtectCallback().
// The bridge stores this C pointer and calls it through its own C trampoline
// (goBridgeProtect) before every connect() to the VPS.
// ---------------------------------------------------------------------------
static int wrapper_protect(int fd) {
    return c_protect_socket(NULL, NULL, fd) ? 1 : 0;
}

// ---------------------------------------------------------------------------
// JNI entry point: startNativeEngine
// ---------------------------------------------------------------------------
JNIEXPORT jint JNICALL
Java_com_example_simpleproxyvpn_SimpleProxyVpnService_startNativeEngine(
        JNIEnv *env, jobject thiz, jint tunFd, jstring serverIp,
        jint serverPort, jstring passwordStr, jbyte xorKey) {

    LOGI("startNativeEngine: tunFd=%d port=%d", (int)tunFd, (int)serverPort);

    // Remember JVM + service for the protect/log callbacks.
    (*env)->GetJavaVM(env, &g_jvm);
    if (g_service != NULL) {
        (*env)->DeleteGlobalRef(env, g_service);
    }
    g_service = (*env)->NewGlobalRef(env, thiz);
    if (g_service == NULL) {
        LOGE("startNativeEngine: NewGlobalRef failed");
        return -1;
    }

    jclass cls = (*env)->GetObjectClass(env, thiz);
    g_protect_method = (*env)->GetMethodID(env, cls, "protectSocket", "(I)Z");
    if (g_protect_method == NULL) {
        LOGE("startNativeEngine: protectSocket method not found");
        return -1;
    }

    // Register the protect wrapper with the Go bridge (C-to-C pointer,
    // no Go func-value cast involved).
    setProtectCallback(wrapper_protect);

    // Ferry the tunnel configuration into Go.
    const char *ip = (*env)->GetStringUTFChars(env, serverIp, NULL);
    const char *pass = (*env)->GetStringUTFChars(env, passwordStr, NULL);
    if (ip == NULL || pass == NULL) {
        LOGE("startNativeEngine: GetStringUTFChars failed");
        if (ip) (*env)->ReleaseStringUTFChars(env, serverIp, ip);
        if (pass) (*env)->ReleaseStringUTFChars(env, passwordStr, pass);
        return -1;
    }
    setTunnelConfig((char *)ip, (int)serverPort, (char *)pass,
                    (unsigned char)xorKey);
    (*env)->ReleaseStringUTFChars(env, serverIp, ip);
    (*env)->ReleaseStringUTFChars(env, passwordStr, pass);

    // Hand the TUN fd to the Go engine (gVisor netstack reads it directly).
    int rc = StartEngine((int)tunFd, VPN_MTU);
    if (rc != 0) {
        LOGE("startNativeEngine: StartEngine failed rc=%d", rc);
        return rc;
    }

    LOGI("startNativeEngine: engine running");
    return 0;
}

// ---------------------------------------------------------------------------
// JNI entry point: stopNativeEngine
// ---------------------------------------------------------------------------
JNIEXPORT void JNICALL
Java_com_example_simpleproxyvpn_SimpleProxyVpnService_stopNativeEngine(
        JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;

    LOGI("stopNativeEngine");
    StopEngine();

    // Release the global service ref. The TUN fd is owned by Kotlin
    // (ParcelFileDescriptor.close()); we must NOT close it here.
    if (g_service != NULL) {
        (*env)->DeleteGlobalRef(env, g_service);
        g_service = NULL;
    }
    g_protect_method = NULL;
}