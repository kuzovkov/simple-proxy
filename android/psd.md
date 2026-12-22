# Задача: Собрать Android-приложение SimpleProxyVPN (VpnService + simple-proxy client)

Создай минимальное, рабочее Android-приложение (Kotlin + нативный модуль на C/C++ через JNI/NDK, либо Go через `gomobile` — предпочтительно **C/C++ через NDK**, чтобы переиспользовать логику из приведённого ниже протокола без лишних зависимостей). Делай в этой папке (android). Поддержка Android 7.  Телефон с архитектурой (Xaiomi Redmi 5 Plus) arm64-v8a.

## 1. Протокол удалённого сервера (строго соблюдать)
Сервер слушает TCP (`AF_INET`, `SOCK_STREAM`, по умолчанию порт `7000`):
1. **Auth (challenge-response):**
   - Сервер присылает `32` байта `challenge` (в открытом виде).
   - Клиент вычисляет `HMAC-SHA256(key = password, data = challenge)` (`32` байта) и отправляет обратно.
   - При ошибке авторизации сервер закрывает сокет.
2. **Заголовок цели (с XOR):**
   - Формируется буфер: `[1 байт: L (длина host, 1..255)] + [L байт: hostname/IP ASCII] + [2 байта: port в network byte order (htons)]`.
   - Весь буфер шифруется `data[i] ^= xor_key` и отправляется одним/гарантированным `send()`.
3. **Ретрансляция (TCP-only):**
   - Клиент -> Сервер: перед `send()` каждый чанк шифруется `^= xor_key`.
   - Сервер -> Клиент: после `recv()` каждый чанк расшифровывается `^= xor_key`.

## 2. Архитектура «всё в одном APK»
- **UI (`MainActivity`)**:
  - Поля: `Server IP`, `Server Port` (default `7000`), `XOR Byte` (hex/int, default `0xAB`), `Password`, `Local Proxy Port` (default `9000`, опционально), `DNS` (default `1.1.1.1` / `8.8.8.8`).
  - Кнопки: `Start` / `Stop`, статус (`Disconnected`, `Connecting`, `Auth OK`, `Running`, `Error: ...`), счётчики/лог последних событий.
  - Сохранение настроек в `SharedPreferences`.
- **Сервис (`SimpleProxyVpnService extends VpnService`)**:
  - Запускается как **Foreground Service** (с постоянным уведомлением и кнопкой/действием остановки).
  - В `VpnService.Builder`:
    - `setSession("SimpleProxyVPN")`
    - `addAddress("10.66.0.2", 32)`
    - `addRoute("0.0.0.0", 0)`
    - `addDnsServer(...)`
    - `setMtu(1360)`
    - **Защита от петли**: исключить IP VPS из маршрутов (если используется `addRoute` по подсетям/исключениям) И обязательно вызывать `protect(socketFd)` для каждого исходящего сокета к VPS.
  - Вызывает `establish()` -> получает `ParcelFileDescriptor` (`tunFd`), передаёт `detachFd()` (или дубликат fd с учётом жизненного цикла) в нативный движок.
- **Нативный движок (`libsimpleproxy_vpn.so` через JNI)**:
  - **Защита сокетов:** реализовать коллбэк в Kotlin/Java `protectSocket(int fd): boolean`, вызывающий `SimpleProxyVpnService.this.protect(fd)` **до** `connect()` к VPS.
  - **Перехват `TUN` -> трафик:**
    - Вариант A (рекомендуемый для скорости): встроить готовый `tun2socks` / `hev-socks5-tunnel` (в `jniLibs` под `arm64-v8a`, при необходимости `armeabi-v7a`) и локальный мост `SOCKS5/HTTP CONNECT -> simple-proxy` **внутри того же процесса/потоков** (слушать строго `127.0.0.1`, не `0.0.0.0`).
    - Вариант B: свой лёгкий TCP-стек поверх `tunFd`, который для TCP-сессий открывает соединение к VPS через `protect()` + HMAC + XOR.
  - **UDP-трафик:** так как `simple-proxy` TCP-only, явно задокументировать и реализовать политику: либо дропать UDP внутри `TUN` (кроме разрешённого DNS, если DNS обрабатывается отдельно), либо не забирать UDP в `TUN`, чтобы клиенты не висли на QUIC/UDP.

## 3. Обязательные исправления протокольного кода при переносе
- Не использовать `strcpy` в буфер фиксированного размера без проверки длины (для IPv4 минимум 16 байт, лучше `getaddrinfo` / `inet_pton` с проверкой).
- Корректно реализовать `guaranteed_recv` / `guaranteed_send` (частичные чтения/записи, `EINTR`).
- В `parse_connect_request` (если используется локальный HTTP CONNECT мост) читать до `\r\n\r\n`, а не полагаться на один `MSG_PEEK`.
- Использовать потоки/event-loop (`pthread` / `poll` / `epoll`), а не `fork()`, для совместимости с Android.
- Реализовать HMAC-SHA256 без внешних тяжёлых зависимостей (встроенная реализация или `boringssl`/mbedtls, если доступно).

## 4. Manifest, совместимость и сборка
- `AndroidManifest.xml`:
  - `<uses-permission android:name="android.permission.INTERNET"/>`
  - `<uses-permission android:name="android.permission.FOREGROUND_SERVICE"/>`
  - `<service android:name=".SimpleProxyVpnService" android:permission="android.permission.BIND_VPN_SERVICE" android:exported="false">` с intent-filter `android.net.VpnService`.
- Поддержка `minSdk` (учесть совместимость со старыми версиями Android, например API 24 / Android 7+, если целевое устройство на нём; проверить `foregroundServiceType` только под `compileSdk`).
- Предоставить:
  1. Готовую структуру проекта (Gradle + `CMakeLists.txt` / `Android.mk`).
  2. Команду сборки APK (`./gradlew assembleDebug`).
  3. Чек-лист проверки: локальный тест `Auth OK`, отсутствие петли маршрутизации на IP VPS, работа браузера и Telegram, поведение при сворачивании экрана и `Stop`.