# SimpleProxyVPN (Android) — спецификация как реализовано

As-built описание приложения в [`android/`](android/README.md:1): источник истины — код, а не исходная постановка задачи. Файл psd.md в папке [`android/`](android/README.md:1) в репозитории **не существует**; актуальная документация — только этот файл (`.tasks/android/psd.md`).

Стек: Kotlin UI + [`VpnService`](android/app/src/main/java/com/example/simpleproxyvpn/SimpleProxyVpnService.kt:15) → тонкий JNI-шим на C ([`libsimpleproxy_vpn.so`](android/app/src/main/jni/simpleproxy_vpn.c:1)) → Go-bridge на c-shared ([`libsimpleproxy_bridge.so`](android/bridge/bridge.go:1)), который встраивает tun2socks с gVisor-стеком. Ручной C TCP-стек, `gomobile`, локальный SOCKS5/HTTP CONNECT-мост и компиляция [`sha256.c`](sha256.c:1)/[`hmac.c`](hmac.c:1) в Android не используются.

Целевое устройство: Xiaomi Redmi 5 Plus, `arm64-v8a` (основная ABI). Также собираются `armeabi-v7a` и `x86_64`; `x86` (i386) исключён — `-buildmode=c-shared` на Android его не поддерживает. `minSdk 24` (Android 7+), `compileSdk`/`targetSdk 33`, `versionCode 1`, `versionName "1.0"`, пакет `com.example.simpleproxyvpn` ([`app/build.gradle`](android/app/build.gradle:8)).

## 1. Протокол удалённого сервера (клиентская часть — в Go-bridge)

Сервер — [`proxy_server.c`](proxy_server.c:156) (TCP, `AF_INET`, порт по умолчанию `7000`). Android-клиент реализует тот же протокол, что и десктопный [`proxy_client.c`](proxy_client.c:1), в [`dialTunnel()`](android/bridge/bridge.go:179) и [`xorConn`](android/bridge/bridge.go:238):

1. **Auth (challenge-response):** сервер присылает 32 байта `challenge` открытым текстом; клиент отвечает `HMAC-SHA256(key = password, data = challenge)` (32 байта). При несовпадении сервер закрывает сокет. HMAC считается стандартными [`crypto/hmac`](android/bridge/bridge.go:207) + [`crypto/sha256`](android/bridge/bridge.go:207), побайтово совместимыми с десктопным [`hmac.c`](hmac.c:1). Серверная сторона при этом неидеальна: challenge заполняется `rand()` без `srand()`/`getrandom`, сравнение — обычным `memcmp` (не constant-time).
2. **Заголовок цели (с XOR):** `[1 байт: L (1..255)] + [L байт: host] + [2 байта: port, big-endian]`; весь буфер XOR-ится с `xor_key` и отправляется целиком ([`guaranteedWrite()`](android/bridge/bridge.go:164)). На Android в `host` всегда попадает **IP**, а не hostname: [`DialContext()`](android/bridge/bridge.go:264) берёт `md.DstIP.String()` из метаданных gVisor. Длина `<= 0` или `> 255` отклоняется.
3. **Ретрансляция (TCP-only):** [`xorConn.Read()`](android/bridge/bridge.go:243) снимает XOR после чтения, [`xorConn.Write()`](android/bridge/bridge.go:251) XOR-ится копию буфера перед записью (исходный буфер вызывающего не мутируется).

XOR — это **обфускация трафика, а не криптография**. Чтения фиксированной длины — [`guaranteedRecv()`](android/bridge/bridge.go:139) (цикл по частичным чтениям, `EOF` в начале → `"connection closed by peer"`, недочитанный буфер → `io.ErrUnexpectedEOF`); аналог `guaranteed_send` — [`guaranteedWrite()`](android/bridge/bridge.go:164).

## 2. Архитектура

```
Приложения устройства ──TCP/UDP──► TUN fd (VpnService, 10.66.0.2/32, MTU 1360)
                                        │
                                        ▼
                    libsimpleproxy_bridge.so (Go, tun2socks/gVisor netstack)
                        │  xorProxy.DialContext → dialTunnel(): HMAC + XOR-заголовок + XOR-реле
                        │  xorProxy.DialUDP: только UDP/53 → dnsOverTCPConn (DNS-over-TCP)
                        │  каждый сокет к VPS: net.Dialer.Control → goBridgeProtect() → VpnService.protect()
                                        ▼
                    libsimpleproxy_vpn.so (тонкий JNI-шим: конфиг, TUN fd, protect-коллбэк)
                                        ▼
                          proxy_server (VPS:7000) ──► реальный target
```

- **UI — [`MainActivity`](android/app/src/main/java/com/example/simpleproxyvpn/MainActivity.kt:20).** Поля (значения по умолчанию берутся в [`loadPreferences()`](android/app/src/main/java/com/example/simpleproxyvpn/MainActivity.kt:144), хранятся в `SharedPreferences("SimpleProxyPrefs")`):
  - `Server IP` — `"127.0.0.1"`; `Server Port` — `"7000"`; `XOR Byte` — `"AB"` (парсится hex без префикса `0x` в [`onStartVpnService()`](android/app/src/main/java/com/example/simpleproxyvpn/MainActivity.kt:188), при ошибке парсинга — `0xAB`); `Password` — `"P@ssw0rd"`; `Local Proxy Port` — `"9000"`; `DNS` — `"1.1.1.1"`.
  - Одна переключаемая кнопка `Start`/`Stop`, `TextView` статуса и лог-поле (прирост через broadcast, автопрокрутка; при `> 500` строк лог очищается). Счётчиков нет.
  - Валидация — только непустые `Server IP`/`Server Port`/`XOR Byte`/`Password`. Затем [`VpnService.prepare()`](android/app/src/main/java/com/example/simpleproxyvpn/MainActivity.kt:181) (запрос разрешения, код `123`), запуск через `startService()` с экстрами `SERVER_IP`/`SERVER_PORT`/`XOR_KEY`/`PASSWORD`; остановка — интентом с action `STOP_VPN`. Статус/лог приходят broadcast'ами [`ACTION_STATUS`](android/app/src/main/java/com/example/simpleproxyvpn/SimpleProxyVpnService.kt:23) / [`ACTION_LOG`](android/app/src/main/java/com/example/simpleproxyvpn/SimpleProxyVpnService.kt:24). Сервис дополнительно биндится (`BIND_AUTO_CREATE`, [`LocalBinder`](android/app/src/main/java/com/example/simpleproxyvpn/SimpleProxyVpnService.kt:39)), но управление через binder не используется — ссылка просто хранится.
  - ⚠️ Поля `Local Proxy Port` и `DNS` **сохраняются, но никуда не передаются**: локального прокси-сервера в приложении нет, а DNS в `Builder` захардкожен (см. ниже). Передаётся только `SERVER_IP`/`SERVER_PORT`/`XOR_KEY`/`PASSWORD`.
- **Сервис — [`SimpleProxyVpnService`](android/app/src/main/java/com/example/simpleproxyvpn/SimpleProxyVpnService.kt:15).** [`onStartCommand()`](android/app/src/main/java/com/example/simpleproxyvpn/SimpleProxyVpnService.kt:92): action `STOP_VPN` → [`stopVpn()`](android/app/src/main/java/com/example/simpleproxyvpn/SimpleProxyVpnService.kt:177) и `START_NOT_STICKY`; иначе [`startVpn()`](android/app/src/main/java/com/example/simpleproxyvpn/SimpleProxyVpnService.kt:111) и `START_STICKY`. [`onDestroy()`](android/app/src/main/java/com/example/simpleproxyvpn/SimpleProxyVpnService.kt:240) и [`onRevoke()`](android/app/src/main/java/com/example/simpleproxyvpn/SimpleProxyVpnService.kt:245) тоже вызывают [`stopVpn()`](android/app/src/main/java/com/example/simpleproxyvpn/SimpleProxyVpnService.kt:177).
  - `Builder`: `setSession("SimpleProxyVPN")`, `addAddress("10.66.0.2", 32)`, `addRoute("0.0.0.0", 0)`, `addDnsServer("1.1.1.1")`, `addDnsServer("8.8.8.8")`, `setMtu(1360)`, `addDisallowedApplication(packageName)` — собственное приложение (в т.ч. туннель к VPS) обходит TUN. Исключения IP VPS из маршрутов нет — защита от петли только через `protect()` и `addDisallowedApplication()`.
  - Порядок запуска: `establish()` → [`startNativeEngine()`](android/app/src/main/java/com/example/simpleproxyvpn/SimpleProxyVpnService.kt:145) → только при успехе `startForeground()` (канал `SimpleProxyVpnChannel`, id `1`, `setOngoing(true)`, action `Stop` → тот же `STOP_VPN`-интент) и broadcast'ы `Auth OK` → `Running`. ⚠️ `Auth OK` означает лишь успешный старт движка: реальной аутентификации в этот момент ещё не было — она происходит на каждое соединение в [`dialTunnel()`](android/bridge/bridge.go:179). Локально `MainActivity` до запуска показывает `Connecting...`.
  - `tunFd` **не** передаётся через `detachFd()`: Kotlin передаёт `vpnInterface!!.fd` как есть, а `ParcelFileDescriptor` остаётся во владении Kotlin — [`stopNativeEngine()`](android/app/src/main/java/com/example/simpleproxyvpn/SimpleProxyVpnService.kt:56) / `StopEngine` fd **не закрывают**; закрытие делает Kotlin в [`stopVpn()`](android/app/src/main/java/com/example/simpleproxyvpn/SimpleProxyVpnService.kt:183).
- **Нативный слой — два `.so`, загружаются в [`companion object init`](android/app/src/main/java/com/example/simpleproxyvpn/SimpleProxyVpnService.kt:28):** сначала `simpleproxy_bridge`, затем `simpleproxy_vpn` (шим линкуется с бриджем через `DT_NEEDED` в [`CMakeLists.txt`](android/app/src/main/jni/CMakeLists.txt:31)).
  - Шим [`simpleproxy_vpn.c`](android/app/src/main/jni/simpleproxy_vpn.c:1) ничего, кроме JNI, не делает: хранит глобальные JVM/service-ссылки, регистрирует [`wrapper_protect()`](android/app/src/main/jni/simpleproxy_vpn.c:122) через `setProtectCallback()`, переносит конфиг через `setTunnelConfig()`, передаёт fd в `StartEngine(fd, VPN_MTU=1360)` и вызывает `StopEngine()` из [`stopNativeEngine()`](android/app/src/main/jni/simpleproxy_vpn.c:186). Протокольный код в нём отсутствует. (Мёртвый код: `c_log` определён, но не используется.)
  - Цепочка `protect()`: [`tunnelDialer.Control`](android/bridge/bridge.go:86) → [`protectBeforeConnect()`](android/bridge/bridge.go:94) (вызывается после создания сокета, **до** `connect()`, таймаут диалерa — 10 с) → C-трэмплин [`goBridgeProtect()`](android/bridge/native.c:22) (указатель хранится в C-глобале [`setProtectCallback()`](android/bridge/native.c:14), в Go-функцию значение **никогда не кастится** — это фикс arm64 SIGABRT) → [`wrapper_protect()`](android/app/src/main/jni/simpleproxy_vpn.c:122) → JNI `CallBooleanMethod` → [`protectSocket()`](android/app/src/main/java/com/example/simpleproxyvpn/SimpleProxyVpnService.kt:59) → `VpnService.protect(fd)`.
  - Логирование через JNI не идёт: Go пишет напрямую в logcat через [`goBridgeLog()`](android/bridge/native.c:34), тег `SimpleProxyBridge` (шим — `SimpleProxyVPN`, Kotlin — `SimpleProxyVpnService`).
- **Дата-плоскость — [`bridge.go`](android/bridge/bridge.go:1).** [`StartEngine()`](android/bridge/bridge.go:487): `fdbased.Open(fd, mtu, 0)` → `tunnel.T().SetProxy(&xorProxy{})` → `core.CreateStack()` с gVisor-нетстеком; единственный экземпляр движка (`stack != nil` → возврат `-1`). [`StopEngine()`](android/bridge/bridge.go:523) — `Close()` + `Wait()`. [`DialContext()`](android/bridge/bridge.go:264) дёргает [`dialTunnel()`](android/bridge/bridge.go:179) в горутине с отменой по `ctx.Done()`. Локального слушателя на `127.0.0.1` и SOCKS5/HTTP CONNECT-моста нет.
- **UDP.** Реле TCP-only, но UDP не отбрасывается на уровне `Builder`: [`DialUDP()`](android/bridge/bridge.go:291) разрешает только порт 53 и возвращает ошибку `"UDP not supported (TCP-only relay)"` для остального — приложения должны откатиться на TCP. DNS мост [`dnsOverTCPConn`](android/bridge/bridge.go:315): на каждый запрос — свежий аутентифицированный туннель к `DstIP:53` через [`dialTunnel()`](android/bridge/bridge.go:179), фрейминг DNS-over-TCP с 2-байтовым префиксом длины, максимум 8 параллельных обменов (`dnsSem`), дедлайн обмена 10 с, очередь ответов на 16 (при переполнении дропается самая старая). [`ReadFrom()`](android/bridge/bridge.go:341) **блокирует** и уважает дедлайн (возвращает `os.ErrDeadlineExceeded`), а не ошибку при пустой очереди — это контракт двух pump-горутин tun2socks `tunnel/udp.go`; обычный error навсегда убивает pump и DNS перестаёт отвечать.

## 3. Отступления от исходной постановки

Исходный план (C-движок через NDK, свой/встроенный tun2socks с локальным SOCKS5/HTTP-мостом, `strcpy`/`getaddrinfo`, `parse_connect_request`, `pthread`/`poll`/`epoll` вместо `fork()`, встроенный HMAC) **не реализован** — его заменил Go-bridge. Фактически:

- Буферные фиксы на C не понадобились: в Android-коде нет `strcpy` и буферов фиксированного размера; строки/байты — нативные типы Go.
- `parse_connect_request` отсутствует целиком — HTTP CONNECT обрабатывает только десктопный [`proxy_client.c`](proxy_client.c:1), а не Android.
- Потоки/event-loop на C не нужны: параллелизм — горутины Go, TCP/IP — gVisor.
- HMAC-SHA256 — stdlib Go, а не [`sha256.c`](sha256.c:1)/[`hmac.c`](hmac.c:1); десктопные бинарии по-прежнему собираются с ними.

## 4. Manifest, совместимость и сборка

- [`AndroidManifest.xml`](android/app/src/main/AndroidManifest.xml:5): только `INTERNET` и `FOREGROUND_SERVICE`; сервис — `android:exported="false"`, `android:permission="android.permission.BIND_VPN_SERVICE"`, intent-filter `android.net.VpnService`, `foregroundServiceType` **не задан** — при поднятии `targetSdk` до 34+ Android 14 потребует `android:foregroundServiceType="specialUse"` и соответствующее разрешение. `MainActivity` — `exported="true"`, launcher.
- Версии: AGP 7.4.2, Kotlin 1.8.10, Gradle 7.5 (только [`gradle-wrapper.properties`](android/gradle/wrapper/gradle-wrapper.properties:1); скрипта `gradlew` в репозитории **нет** — Gradle запускается напрямую, JDK 11 обязателен). Go 1.27+ (`go 1.27.1` в [`go.mod`](android/bridge/go.mod:3)), NDK 23.1.7779620. tun2socks вендорен в [`android/third_party/tun2socks/`](android/third_party/tun2socks/go.mod:1) и подключён `replace`-директивой.
- Сборка — **сначала бридж, потом Gradle** (Gradle не собирает Go и пакует `jniLibs/**` как есть; устаревший `.so` молча попадёт в APK; [`CMakeLists.txt`](android/app/src/main/jni/CMakeLists.txt:19) падает с `FATAL_ERROR`, если бриджа для ABI нет):

  ```bash
  cd android
  ./build_bridge.sh   # Go 1.27, GOROOT=/home/user1/go-sdk (жёстко задан в скрипте), NDK по умолчанию /home/user1/Android/Sdk/ndk/23.1.7779620
  JAVA_HOME=/path/to/jdk11 /path/to/gradle-7.5/bin/gradle assembleDebug
  ```

  APK: `app/build/outputs/apk/debug/app-debug.apk` (release — `assembleRelease`). Release подписан закоммиченным `app/release.keystore` с паролями, прописанными в [`app/build.gradle`](android/app/build.gradle:33) — тест-only, для реального релиза заменить. Debug и release подписаны разными ключами: `adb install -r` между ними упадёт с `INSTALL_FAILED_UPDATE_INCOMPATIBLE` (нужен uninstall, с потерей сохранённых настроек).
- Автоматических тестов нет (нет `src/test`/`src/androidTest`); проверка — ручной чек-лист из [`android/README.md`](android/README.md:286): `Auth OK`/`Running`, `tunnel established to <host>:<port> via <vps>:7000` в logcat, отсутствие петли на IP VPS, браузер и Telegram, сворачивание экрана, `Stop` из уведомления, `adb shell ping -c2 example.com` и `curl -sI https://example.com` при активном VPN.

## 5. Известные ограничения

- Поля `Local Proxy Port` и `DNS` в UI — декоративные (сохраняются, не используются).
- `Auth OK` в UI — не подтверждение аутентификации, а успешный старт движка.
- Серверный адрес в бридже идёт через `net.JoinHostPort` + `net.Dialer`, поэтому поле принимает не только IPv4, но и hostname/IPv6, хотя лейбл — `Server IP`.
- Только один экземпляр движка за раз; не-53 UDP отклоняется; DNS-ответы ограничены 4096 байтами.
- Значения по умолчанию `P@ssw0rd` / `AB` (`0xAB`) — поменять на сервере и в приложении; реальные секреты не логировать (в логах только `xorKey` в hex и адреса).
