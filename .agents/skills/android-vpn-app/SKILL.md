---
name: android-vpn-app
description: Build, install, debug, and modify the SimpleProxyVPN Android app in `android/` (Kotlin UI + Go tun2socks bridge + thin JNI shim, VpnService TUN). Use when asked to build the APK, install it via ADB, debug it on a phone, or change the VPN/bridge/JNI code — and remember the wire protocol is implemented three times (`proxy_client.c`, `proxy_server.c`, `android/bridge/bridge.go`), so protocol edits must be mirrored in all of them.
---

<objective>
Enable an agent to build, run, debug, and safely modify the Android VPN app
(`android/`), which routes all device TCP traffic through the same XOR relay
protocol implemented by `proxy_client.c` / `proxy_server.c`. The data plane is
a Go c-shared library (`libsimpleproxy_bridge.so`) embedding tun2socks' gVisor
netstack; the C/JNI layer (`libsimpleproxy_vpn.so`) is only a shim.
</objective>

<architecture>
```
Device apps ──all TCP──► TUN fd (VpnService, 10.66.0.2/32, MTU 1360)
                            │
                            ▼
                 libsimpleproxy_bridge.so (Go — android/bridge/bridge.go)
                   tun2socks gVisor netstack (vendored: android/third_party/tun2socks)
                   │  xorProxy.DialContext → dialTunnel(): HMAC auth + XOR header + XOR relay
                   │  xorProxy.DialUDP    → only UDP/53 bridged to DNS-over-TCP (dnsOverTCPConn)
                   │  every VPS socket protected before connect() via
                   │  net.Dialer Control → goBridgeProtect(fd) → wrapper_protect → JNI
                   ▼
               proxy_server (VPS:7000) ──► real target
```

| File | Role |
|------|------|
| `android/app/src/main/java/com/example/simpleproxyvpn/MainActivity.kt` | Two-screen UI: profile list (`activity_main.xml`) + profile form (`activity_profile.xml`: name, server IP/port, XOR hex, password, local proxy port, DNS, logs). Saves only on Save/Start; Start of another profile stops the running one; running profile cannot be deleted; status from local broadcasts |
| `android/app/src/main/java/com/example/simpleproxyvpn/Profile.kt` | Profile model; `isComplete()` gates the list play/stop icon |
| `android/app/src/main/java/com/example/simpleproxyvpn/ProfileStore.kt` | Profiles as JSON (`PROFILES_JSON`) + `ACTIVE_PROFILE_ID` in `SimpleProxyPrefs`; migrates legacy single-config keys on first run |
| `android/app/src/main/java/com/example/simpleproxyvpn/ProfileAdapter.kt` | RecyclerView adapter: row/pencil open the form, play/stop for complete profiles, green highlight for the active profile |
| `android/app/src/main/java/com/example/simpleproxyvpn/SimpleProxyVpnService.kt` | `VpnService` foreground service. Builds the TUN interface (`VpnService.Builder`: address `10.66.0.2/32`, route `0.0.0.0/0`, DNS 1.1.1.1 + 8.8.8.8, MTU 1360), loads `libsimpleproxy_bridge.so` then `libsimpleproxy_vpn.so`, calls `startNativeEngine(...)`, hosts the `protectSocket(fd)` callback |
| `android/app/src/main/jni/simpleproxy_vpn.c` | Thin JNI shim: `startNativeEngine()`/`stopNativeEngine()`, keeps JVM/service refs, registers `wrapper_protect` with the bridge via `setProtectCallback()`, ferries config + TUN fd to Go (`setTunnelConfig`/`StartEngine`/`StopEngine`). No protocol code. |
| `android/bridge/bridge.go` | Go engine: opens the TUN via `fdbased.Open("<fd>", mtu, 0)`, `core.CreateStack` + `tunnel.T()`, `xorProxy` (`dialTunnel()`/`xorConn`), `dnsOverTCPConn` DNS-over-TCP bridge, `StartEngine`/`StopEngine`/`setTunnelConfig` cgo exports |
| `android/bridge/native.c` / `native.h` | C helper TU compiled into the bridge: `setProtectCallback()` (stores fn ptr in a C global), `goBridgeProtect()` trampoline, `goBridgeLog()` → logcat tag `SimpleProxyBridge`. Separate TU on purpose (cgo preamble duplicate-symbol trap). |
| `android/bridge/go.mod` | Go module `simpleproxy/bridge`; `replace github.com/xjasonlyu/tun2socks/v2 => ../third_party/tun2socks` |
| `android/third_party/tun2socks/` | Vendored tun2socks (`tunnel/`, `core/`, `proxy/`, …) on top of gVisor netstack |
| `android/app/src/main/jniLibs/<abi>/libsimpleproxy_bridge.so` (+ `.h`) | Prebuilt Go bridge — committed artifact, built by `android/build_bridge.sh`, packaged verbatim by Gradle |
| `android/build_bridge.sh` | Cross-builds the bridge for `arm64-v8a`, `armeabi-v7a`, `x86_64` into jniLibs (Go 1.27 at `GOROOT=/home/user1/go-sdk`, NDK 23.1.7779620) |
| `android/app/src/main/jni/CMakeLists.txt` | Builds the shim, links against the prebuilt bridge `.so` for `ANDROID_ABI`. Root `sha256.c`/`hmac.c` are NOT compiled here anymore (Go uses stdlib crypto). |
| `android/app/build.gradle` | AGP module: compileSdk/targetSdk 33, minSdk 24, `abiFilters` (no `x86`), release signing from `app/release.keystore` (test-only keystore committed on purpose) |
| `android/app/src/main/AndroidManifest.xml` | INTERNET + FOREGROUND_SERVICE; service with `BIND_VPN_SERVICE` permission and `android.net.VpnService` intent filter |
| `.tasks/android/psd.md` | Original task spec (Russian) — authoritative requirements |
| `android/README.md` | Full build/install/ADB/debug instructions and testing checklist |

Design constraints:

- **Protocol reuse**: the bridge speaks the exact wire protocol of `proxy_client.c`
  (32-byte server challenge → `HMAC-SHA256(password, challenge)` → XOR'd
  `[len:1][host:L][port:2 BE]` header → XOR-relayed bytes). Any protocol change
  must be mirrored in `proxy_client.c`, `proxy_server.c`, AND `android/bridge/bridge.go`.
- **Socket protection ordering**: every VPS-bound socket must be protected BEFORE
  `connect()` (routing-loop guard). Implemented as `net.Dialer.Control` →
  `goBridgeProtect(fd)` (C ABI) → `wrapper_protect` (shim) → JNI → Kotlin
  `protectSocket()` → `VpnService.protect(fd)`.
- **Callback design (arm64 SIGABRT lesson)**: a C function pointer is NEVER cast to
  a Go func value. The protect pointer lives in a C global (native.c) and is only
  ever invoked through the C trampoline. Logging needs no callback: Go calls
  `__android_log_print` directly.
- **UDP policy**: only UDP/53 is bridged (DNS-over-TCP: fresh authenticated tunnel
  per query, 2-byte DoT length framing, ≤8 concurrent exchanges, 10 s exchange
  deadline). All other UDP (QUIC etc.) is rejected and apps fall back to TCP. The
  XOR relay itself is TCP-only; do not "fix" non-DNS UDP by forwarding it.
- **tun2socks UDP pump contract (critical)**: `tunnel/udp.go pipePacket()` starts a
  `remote→origin` pump that calls `ReadFrom` on the `DialUDP` result immediately.
  `ReadFrom` MUST block and honor `SetReadDeadline` (returning a `net.Error`
  timeout on expiry). A plain "no data" error kills the pump forever: DNS tunnels
  keep getting dialed but responses never reach the app — this was the
  "Start ⇒ phone loses internet" bug; keep `dnsOverTCPConn` deadline-aware.
- XOR is obfuscation, not encryption — keep that wording in any user-facing text.
</architecture>

<process>
<when_building>
Order matters: Gradle NEVER builds Go code; it packages `jniLibs/` verbatim.

```bash
cd android
./build_bridge.sh    # after ANY android/bridge/*.go|*.c edit; refreshes jniLibs/*/.so
                     # needs Go 1.27 (GOROOT=/home/user1/go-sdk) + NDK 23.1.7779620
JAVA_HOME=/usr/lib/jvm/java-11-openjdk-amd64 ~/tools/gradle-7.5/bin/gradle assembleDebug
JAVA_HOME=/usr/lib/jvm/java-11-openjdk-amd64 ~/tools/gradle-7.5/bin/gradle assembleRelease
# Outputs:
#   app/build/outputs/apk/debug/app-debug.apk
#   app/build/outputs/apk/release/app-release.apk (signed with app/release.keystore)
```

- AGP 7.4.2 + Gradle 7.5 require JDK 11 to RUN Gradle (the app itself stays Java-8
  compatible). Running Gradle under JDK 8 fails with
  "No matching variant of com.android.tools.build:gradle:7.4.2".
- If root `sha256.c` / `hmac.c` changed, rebuild the two desktop binaries too —
  they are the only artifacts still compiling them.
</when_building>

<when_installing>
```bash
adb devices                # confirm phone connected (USB debugging enabled)
adb install -r app/build/outputs/apk/debug/app-debug.apk   # -r keeps app data
```
Prefer the debug build on test phones. Debug and release APKs are signed
differently — installing one over the other needs `adb uninstall
com.example.simpleproxyvpn` first, which WIPES saved app settings. On first
Start Android shows a VPN permission prompt; without it `establish()` fails.
</when_installing>

<when_debugging>
```bash
adb logcat -c
adb logcat -s SimpleProxyBridge:V SimpleProxyVPN:V SimpleProxyVpnService:V AndroidRuntime:E
adb logcat -d | grep -iE "FATAL|AndroidRuntime|simpleproxy"
```
- `SimpleProxyBridge` = Go bridge logs; `SimpleProxyVPN` = JNI shim;
  `SimpleProxyVpnService` = Kotlin service.
- Expected happy-path logs: `tun2socks engine started` → `protect(fd=…) -> true`
  → `tunnel established to <host>:<port> via <vps>:7000` (per TCP conn AND per
  DNS query). For DNS success also check the device itself:
  `adb shell ping -c2 example.com` (resolution proves the DNS-over-TCP bridge
  delivered the response) and `adb shell curl -sI -m10 https://example.com`.
- Symptoms and meanings:
  - `tunnel established to 1.1.1.1:53` lines but apps can't resolve → the UDP
    pump contract is violated again (see known_issues).
  - `protect callback not registered` → shim didn't call `setProtectCallback()`.
  - SIGABRT/SIGSEGV around callbacks → someone re-introduced a Go func-value
    cast of a C pointer.
</when_debugging>

<when_modifying>
1. Read `.tasks/android/psd.md` first — it is the authoritative spec (protocol, UI fields,
   manifest requirements, portability constraints).
2. Kotlin UI/service changes stay in `MainActivity.kt` / `SimpleProxyVpnService.kt`
   (+ `Profile.kt` / `ProfileStore.kt` / `ProfileAdapter.kt` for profiles).
   Keep the broadcast actions (`ACTION_STATUS`, `ACTION_LOG`) stable — `MainActivity`
   parses status strings ("Running", "Auth OK", "Disconnected", "Error") by substring.
   Profile form edits must stay unsaved until Save/Start; the entry screen is the
   profile list, never the form (no keyboard on launch).
3. JNI/bridge signature changes (`setTunnelConfig`, `StartEngine`, `StopEngine`,
   `setProtectCallback`) must stay consistent across `bridge.go` (`//export`),
   `simpleproxy_vpn.c` (`extern`), and `SimpleProxyVpnService.kt` (`external fun`).
   The native method name includes the service class; renaming the class breaks the
   JNI binding.
4. New sockets to the VPS must go through `protectBeforeConnect` (the `net.Dialer`
   Control hook) — protect BEFORE `connect()`.
5. New fixed-size reads in Go must use `guaranteedRecv()` (io.ReadFull-style loop),
   matching the desktop `guaranteed_recv()` pattern.
6. If the wire protocol changes, update `proxy_client.c`, `proxy_server.c`, and
   `bridge.go` symmetrically in the same change.
7. Do not touch `sha256.c`/`hmac.c` semantics; they remain the desktop
   implementations the Go bridge must stay byte-compatible with.
8. After bridge edits: `./build_bridge.sh` then `gradle assembleDebug` and reinstall.
   A stale jniLibs `.so` silently ships old code.
</when_modifying>
</process>

<known_issues>
Verify before relying on existing behavior — these are real, documented constraints:

- Gradle does not compile the Go bridge: forget `build_bridge.sh` and the APK ships
  the previous `.so`. The committed jniLibs artifacts must be refreshed with each
  bridge change.
- `dnsOverTCPConn` implements the tun2socks `pipePacket` contract: `ReadFrom`
  blocks on a 16-deep response queue honoring `SetReadDeadline`
  (`os.ErrDeadlineExceeded` on expiry); `WriteTo` returns immediately and runs the
  DoT exchange on a goroutine capped by `dnsSem` (8 concurrent tunnels, 10 s
  deadline each). Violating this (e.g. returning plain errors on empty queue)
  reproduces the historical "phone loses internet after Start" bug.
- One `dnsOverTCPConn` + one tunnel dial per UDP flow (app socket ↔ DNS server);
  every lookup pays a full TCP+HMAC+header round trip. Responses are matched by DNS
  transaction IDs downstream, so out-of-order completion is fine.
- `tunnel.T()` is a process-global singleton: `StartEngine` returns -1 if an engine
  is already running; UDP flows idle-close after tun2socks' 60 s session timeout.
- `tun_fd` is owned by Kotlin: `stopNativeEngine()` must NOT close it (historical
  double-close bug with `vpnInterface.close()` in `stopVpn()`).
- The UI "Local Proxy Port" and "DNS" fields (per profile, in `PROFILES_JSON`) are
  saved but never reach the engine (DNS servers are hardcoded to 1.1.1.1/8.8.8.8 in the
  `VpnService.Builder`).
- Material Components 1.8 has no `colorOnSurfaceVariant` (Material 3 only) — using it
  crashes layout inflation; use `@color/secondary_text` with a `values-night` variant.
  Gradle 7.5 on this machine lives at `~/tools/gradle-7.5` (download from
  services.gradle.org if missing); UI-only changes need no `build_bridge.sh`.
- The bridge accepts hostnames/IPv6 in the VPS field (it goes through `net.Dial`);
  the old C engine was IPv4-only. Target hosts in the XOR header are IP strings
  from the netstack (≤255 bytes).
- `x86` ABI is excluded (`abiFilters`): Go `-buildmode=c-shared` has no
  android/386 support.
- Release keystore + passwords are committed (`android/app/release.keystore`,
  `android/app/build.gradle`) — test-only, never reuse for anything real.
- No `foregroundServiceType` on the service; raising targetSdk to 34+ will require
  `android:foregroundServiceType="specialUse"` plus the matching permission.
- Same root-level protocol weaknesses apply to the Go bridge as to the C code:
  `rand()`-based challenge on the server side, non-constant-time HMAC compare in
  `proxy_server.c` (the Go bridge uses `crypto/hmac.Equal`-style comparison),
  default `P@ssw0rd` / `0xAB` defaults.
</known_issues>

<success_criteria>
- `./build_bridge.sh` succeeds and `gradle assembleDebug`/`assembleRelease` build
  cleanly from `android/` (with JDK 11; AGP 7.4.2 + Gradle 7.5).
- App installs via `adb install -r`; Start shows status "Running" after the VPN
  permission is granted; logcat shows `tun2socks engine started` and
  `tunnel established to … via <vps>:7000`.
- On-device checklist passes (android/README.md): `adb shell ping -c2 example.com`
  resolves + replies, `curl https://example.com` returns HTTP through the tunnel,
  browser and Telegram work, no routing loop for the VPS IP, Stop from the
  notification tears the tunnel down (`tun2socks engine stopped`).
- Protocol edits landed symmetrically in `proxy_client.c`, `proxy_server.c`, and
  `bridge.go`; jniLibs artifacts rebuilt with `build_bridge.sh` before assembling.
</success_criteria>
