# AGENTS.md

Guidance for coding agents working in this repository.

## Project Overview

`simple-proxy` is a minimal encrypted-tunnel HTTP proxy written in C (POSIX sockets, no external
dependencies). It consists of two programs that form an obfuscating relay chain:

```
Browser ──HTTP CONNECT──► proxy_client (local, port 9000)
                              │  XOR-encrypted TCP + HMAC-SHA256 challenge auth
                              ▼
                          proxy_server (remote, port 7000)
                              │  plain TCP (XOR-decrypted)
                              ▼
                          Target host (e.g. example.com:443)
```

- `proxy_client.c` — local proxy the browser points at. Accepts `CONNECT host:port` requests,
  authenticates to the remote server, sends the target address inside an XOR-obfuscated header,
  then relays both directions XOR-encrypting/decrypting on the fly.
- `proxy_server.c` — remote relay deployed on a public server. Forks per connection, performs an
  HMAC-SHA256 challenge/response authentication, reads the XOR-obfuscated target header, connects
  to the real target, and relays traffic (decrypting client→target, encrypting target→client).

The "encryption" is a single-byte XOR (default `0xAB`, configurable via `-x`) — this is **traffic
obfuscation, not cryptography**. Do not describe it as secure encryption in docs or comments.

## Repository Layout

| Path | Purpose |
|------|---------|
| `proxy_client.c` | Local HTTP CONNECT proxy (browser side) |
| `proxy_server.c` | Remote XOR relay server (destination side) |
| `sha256.c` / `sha256.h` | SHA-256 implementation by Brad Conte (public domain) — do not modify |
| `hmac.c` / `hmac.h` | HMAC-SHA256 built on top of `sha256.c`; single API: `hmac_sha256(key, key_len, msg, msg_len, out[32])` |
| `readme.md` | Build/run instructions (mixed English/Russian), systemd unit examples |
| `proxy_client`, `proxy_server` | Prebuilt binaries (committed artifacts — rebuild after code changes) |
| `android/` | Android VPN app (Kotlin UI + Go/tun2socks bridge + thin JNI shim) — see "Android VPN App" below |
| `android/bridge/bridge.go` | Go c-shared lib `libsimpleproxy_bridge.so`: tun2socks/gVisor netstack + the Android-side XOR tunnel client |
| `android/bridge/native.c` / `native.h` | C layer compiled into the bridge: protect-callback storage/trampoline + logcat logging |
| `android/third_party/tun2socks/` | Vendored tun2socks (wired via `replace` in `android/bridge/go.mod`) |
| `android/app/src/main/jni/simpleproxy_vpn.c` | Thin JNI shim: ferries config/TUN fd to the Go bridge, registers the protect callback (no protocol code) |
| `android/app/src/main/jniLibs/<abi>/` | Prebuilt `libsimpleproxy_bridge.so` — committed artifact, rebuild via `android/build_bridge.sh` |
| `android/build_bridge.sh` | Builds the Go bridge for arm64-v8a / armeabi-v7a / x86_64 into jniLibs |
| `android/psd.md` | Original task spec for the Android app (Russian) |
| `android/README.md` | Android build/install/debug instructions |
| `windows/` | Windows client `simpleproxy_win.exe` (pure Win32 C, MinGW-w64 cross-build) — see "Windows Client" below |
| `windows/Makefile` | Cross-build: `make` (x64 → `build/`), `make win32` (i686 → `build32/`) |
| `.tasks/windows/psd.md` | Original task spec for the Windows client (Russian) |

There is **no Makefile, CMake, or package manager**. Each program is built from its own sources:

```bash
gcc -Wall proxy_server.c sha256.c hmac.c -o proxy_server
gcc -Wall proxy_client.c sha256.c hmac.c -o proxy_client
```

Both binaries must be rebuilt whenever shared code (`sha256.c`, `hmac.c`) changes.

## Runtime Configuration

Global mutable configuration variables exist in both `proxy_client.c` and `proxy_server.c`
(e.g. `XOR_KEY`, `PROXY_PORT`, `SERVER_PASSWORD`). CLI options override them via `getopt_long`:

Server (`proxy_server`):

```
./proxy_server [-x xor-byte] [-l listen-port] [-k secret-key] [--help]
```

Client (`proxy_client`):

```
./proxy_client [-s server-host] [-x xor-byte] [-l listen-port] [-k secret-key] [-p server-port] [--help]
```

Important: client and server must agree on the XOR byte (`-x`) and secret key (`-k`), otherwise
authentication fails or the header cannot be decoded.

## Wire Protocol (client ↔ server)

1. **Auth handshake** — on every new TCP connection the *server* sends a 32-byte challenge; the
   client responds with `HMAC-SHA256(password, challenge)` (32 bytes). The server compares with
   `memcmp` and closes the connection on mismatch. See `handle_connection()` in
   `proxy_server.c` and `connect_to_remote_proxy()` in `proxy_client.c`.
2. **Target header** — after auth the client sends a header (all bytes XOR'd with `XOR_KEY`):
   `[addr_len: 1 byte][hostname: addr_len bytes][port: 2 bytes big-endian]`.
   Built by `send_xor_header()` (client) and parsed by `read_and_process_header()` (server).
3. **Relay** — after the header, both directions are raw byte streams, every chunk XOR'd with
   `XOR_KEY` in transit. `BUFFER_SIZE` is 4096; hostnames are capped at `MAX_HOSTNAME_LEN` (255).

Any change to the header layout or handshake order must be made symmetrically in **all three**
implementations of the protocol: `proxy_client.c`, `proxy_server.c`, and
`android/bridge/bridge.go` (`dialTunnel()`/`xorConn` — the Android side). The C files
intentionally duplicate the shared protocol helpers (`xor_data`, port byte helpers) because
there is no shared library.

## Coding Conventions

- C99/GNU-style POSIX C; compile must stay clean with `gcc -Wall`.
- Code comments and several log messages are in **Russian**; keep comments in the language of the
  surrounding code when editing.
- One program = one self-contained translation unit plus `sha256.c`/`hmac.c`. Don't introduce new
  library dependencies or headers outside the C standard + POSIX.
- Socket helpers: use the existing `guaranteed_recv()` pattern (loops over partial reads, retries
  on `EINTR`) for any new fixed-size reads.
- Relay loops use `select()`; keep `EINTR` retry handling when modifying them.

## Known Issues / Pitfalls (verify before relying on this code)

- `REMOTE_PROXY_IP` in `proxy_client.c` is `char[15]`; `strcpy(REMOTE_PROXY_IP, optarg)` for `-s`
  can overflow with IPv6 or long inputs. Use bounded copies when touching this.
- The auth challenge is filled with `rand()` and never seeded with a CSPRND (`srand`/`getrandom`);
  it is not cryptographically random.
- HMAC comparison uses `memcmp` (not constant-time).
- `parse_connect_request()` consumes only one `recv()` chunk to strip the HTTP request; requests
  split across packets are not handled reliably.
- `connect_to_remote_proxy()` does not close `remote_sock` on the challenge-receive failure path.
- `clean_up_zombies()` is defined but unused; reaping relies on `signal(SIGCHLD, SIG_IGN)` being
  set inside the accept loop.
- Default password `P@ssw0rd` and default XOR key `0xAB` are hardcoded; do not log real secrets.

## Testing

No test suite exists. Manual smoke test (both programs can run on one machine):

```bash
./proxy_server -k testpass -l 7000 &
./proxy_client -k testpass -s 127.0.0.1 -p 7000 -l 9000 &
curl -x http://127.0.0.1:9000 -k https://example.com -I   # expect HTTP headers back
kill %1 %2
```

Production deployment uses the systemd units documented in `readme.md`
(`/etc/systemd/system/xor-proxy.service`, `http-proxy-client.service`).

## Android VPN App

`android/` contains a full-traffic VPN app (`SimpleProxyVPN`, package `com.example.simpleproxyvpn`)
that routes all device TCP traffic through the same XOR relay protocol used by `proxy_client`/
`proxy_server`. It targets Android 7+ (minSdk 24, targetSdk 33; reference device: Xiaomi Redmi 5
Plus, arm64-v8a). The original task spec is `android/psd.md` (Russian).

### Architecture

The hand-rolled C TCP stack was replaced by a **Go c-shared bridge** embedding tun2socks' gVisor
netstack (a real TCP/IP stack). `libsimpleproxy_vpn.so` is now only a thin JNI shim.

```
Device apps ──all TCP──► TUN fd (VpnService, 10.66.0.2/32, MTU 1360)
                            │
                            ▼
                 libsimpleproxy_bridge.so (Go — android/bridge/bridge.go)
                   tun2socks gVisor netstack (vendored: android/third_party/tun2socks)
                   │  xorProxy.DialContext → dialTunnel(): HMAC auth + XOR header + XOR relay
                   │  xorProxy.DialUDP    → only UDP/53 bridged to DNS-over-TCP (dnsOverTCPConn)
                   │  every VPS socket: net.Dialer Control → goBridgeProtect() → VpnService.protect()
                   ▼
               proxy_server (VPS:7000) ──► real target
```

| File | Role |
|------|------|
| `android/app/src/main/java/.../MainActivity.kt` | Two-screen UI: profile list (`activity_main.xml`) + profile form (`activity_profile.xml`, fields + logs). Saves only on Save/Start; Start of another profile stops the running one; running profile cannot be deleted |
| `android/app/src/main/java/.../Profile.kt` | Profile model (name, server IP/port, XOR key, password, local proxy port, DNS); `isComplete()` gates the list play/stop icon |
| `android/app/src/main/java/.../ProfileStore.kt` | Profiles as JSON (`PROFILES_JSON`) + `ACTIVE_PROFILE_ID` in `SimpleProxyPrefs`; migrates legacy single-config keys on first run |
| `android/app/src/main/java/.../ProfileAdapter.kt` | RecyclerView adapter: row tap / pencil open the form, play/stop for complete profiles, green highlight for the active profile |
| `android/app/src/main/java/.../SimpleProxyVpnService.kt` | `VpnService` foreground service; builds the TUN interface, loads both `.so`s, hosts the `protectSocket(fd)` callback; UI-only `isRunning` getter |
| `android/app/src/main/jni/simpleproxy_vpn.c` | Thin JNI shim: keeps JVM refs, registers `wrapper_protect` via `setProtectCallback()`, ferries config + TUN fd to Go (`setTunnelConfig`/`StartEngine`/`StopEngine`) |
| `android/bridge/bridge.go` | Go engine: `fdbased` TUN device, `core.CreateStack`, `xorProxy` (`dialTunnel`, `xorConn`), `dnsOverTCPConn` DNS bridge |
| `android/bridge/native.c` / `native.h` | C layer compiled into the bridge: `setProtectCallback` (fn ptr in a C global), `goBridgeProtect` trampoline, `goBridgeLog` (logcat tag `SimpleProxyBridge`) |
| `android/bridge/go.mod` | Go module; `replace github.com/xjasonlyu/tun2socks/v2 => ../third_party/tun2socks` |
| `android/app/src/main/jni/CMakeLists.txt` | Builds the shim and links it against the prebuilt bridge `.so`; root `sha256.c`/`hmac.c` are NO LONGER compiled here |

Key design points:

- **Protocol implementations**: the wire protocol lives in three places — `proxy_client.c`,
  `proxy_server.c`, and `android/bridge/bridge.go` (`dialTunnel()`/`xorConn`). Protocol changes
  must be mirrored in all three; `simpleproxy_vpn.c` contains no protocol code anymore.
- **Callback plumbing (arm64 SIGABRT lesson)**: a C function pointer must NEVER be cast to a Go
  func value. Protect path: Go → `goBridgeProtect(fd)` (C ABI trampoline in native.c) →
  `wrapper_protect` (shim) → JNI → Kotlin `protectSocket()` → `VpnService.protect(fd)`, always
  BEFORE `connect()` (routing-loop guard). Logging: Go writes to logcat directly via
  `__android_log_print` — no JNI.
- **UDP policy**: only UDP/53 is accepted by `DialUDP` and bridged to DNS-over-TCP
  (`dnsOverTCPConn`: fresh authenticated tunnel per query, 2-byte DoT length framing, ≤8
  concurrent exchanges, 10 s exchange deadline, 16-deep response queue). All other UDP is
  rejected and apps fall back to TCP. The XOR relay itself is TCP-only.
- **tun2socks UDP pump contract (critical)**: `tunnel/udp.go pipePacket()` runs two goroutines
  over whatever `DialUDP` returns; the `remote→origin` pump calls `ReadFrom` immediately, so
  `ReadFrom` MUST block and honor `SetReadDeadline` (returning a `net.Error` timeout on expiry).
  Returning a plain error when the queue is empty permanently kills the pump: DNS tunnels get
  dialed but responses never reach the app — the classic "Start ⇒ phone loses internet" bug.
- **Go crypto**: the bridge authenticates with stdlib `crypto/hmac` + `crypto/sha256`
  (byte-compatible with `hmac.c`); the root `sha256.c`/`hmac.c` are only used by the desktop
  binaries now.
- **Server address flexibility**: `cfgServerIP` goes into `net.Dial`, so the VPS field accepts
  hostnames and IPv6 too (the old C engine was IPv4-only).
- **Profile UI** (spec: `.tasks/android/interface.md`): the entry screen is a profile list
  (v2rayNG-style), not the form — no keyboard on launch (`windowSoftInputMode="stateHidden"`,
  no programmatic focus). Form edits are written to `ProfileStore` only on Save or Start;
  back with dirty fields asks to discard. Profile name defaults to the server host when
  empty. The running profile is green in the list and cannot be deleted; starting a
  different profile issues STOP first. Theme is `NoActionBar` DayNight (custom header with
  back arrow / add button).

### Build / install / debug

```bash
cd android
./build_bridge.sh   # REQUIRED after any bridge.go/native.c edit — Gradle never builds Go code.
                    # Needs Go 1.27 (GOROOT=/home/user1/go-sdk) + NDK 23.1.7779620.
JAVA_HOME=/usr/lib/jvm/java-11-openjdk-amd64 ~/tools/gradle-7.5/bin/gradle assembleDebug    # AGP 7.4.2 requires JDK 11
JAVA_HOME=/usr/lib/jvm/java-11-openjdk-amd64 ~/tools/gradle-7.5/bin/gradle assembleRelease  # signed with app/release.keystore
adb install -r app/build/outputs/apk/debug/app-debug.apk
adb logcat -s SimpleProxyBridge:V SimpleProxyVPN:V SimpleProxyVpnService:V AndroidRuntime:E
```

- Bridge (Go) logs use tag `SimpleProxyBridge`; happy path: `tun2socks engine started`, then
  `tunnel established to <host>:<port> via <vps>:7000` for every TCP connection AND every DNS
  query.
- Debug and release APKs are signed differently: `adb install -r` across them fails with
  `INSTALL_FAILED_UPDATE_INCOMPATIBLE` — uninstall first (this wipes saved app settings).
- The `x86` ABI is excluded via `abiFilters` (Go `-buildmode=c-shared` has no android/386 support).

Full instructions (SDK paths, ADB workflow, testing checklist) are in `android/README.md`.

### Android-specific known issues / pitfalls

- Gradle packages `jniLibs/**` verbatim: a stale `libsimpleproxy_bridge.so` silently ships old
  Go code. Always run `./build_bridge.sh` after bridge edits, before assembling.
- One `dnsOverTCPConn` + one tunnel dial per UDP flow (app socket ↔ DNS server); each lookup
  pays a full TCP connect + HMAC + header round trip. Responses are matched by the caller via
  DNS transaction IDs, so out-of-order completion is fine.
- The tunnel handler (`tunnel.T()`) is a process-global singleton — only one engine instance may
  run at a time (`StartEngine` returns -1 if one is already running); UDP flows idle-close after
  tun2socks' 60 s session timeout.
- `tun_fd` is owned by Kotlin: `stopNativeEngine()` must NOT close it (historical double-close
  bug with `vpnInterface.close()` in `SimpleProxyVpnService.stopVpn()`).
- The UI "Local Proxy Port" and "DNS" fields (per profile, in `PROFILES_JSON`) are saved but
  never reach the engine (DNS servers are hardcoded to 1.1.1.1/8.8.8.8 in the `VpnService.Builder`).
- Material Components 1.8 has no `colorOnSurfaceVariant` (Material 3 only) — using it in a
  layout crashes inflation; use `@color/secondary_text` with a `values-night` variant instead.
  Icon tints: header buttons use `?attr/colorOnSurface`, row buttons use explicit white
  (rows keep dark backgrounds in both themes).
- Release signing credentials are committed in `android/app/build.gradle` and
  `android/app/release.keystore` (test-only keystore; never reuse for anything real).
- The manifest declares `FOREGROUND_SERVICE` but no `foregroundServiceType`; if targetSdk is ever
  raised to 34+, Android 14 will require `android:foregroundServiceType="specialUse"` (or
  similar) and the matching permission.

## Windows Client (`windows/`)

`simpleproxy_win.exe` — Win 7/11 client with a v2rayNG-style profile list (owner-draw **LISTBOX**,
not ListView — `LVM_SETITEMHEIGHT`/header-hiding are unreliable under Wine) and a profile form.
HTTP mode = local CONNECT proxy on 127.0.0.1; TUN mode = Wintun adapter `10.66.0.2` + userland TCP
(`tcpstack.c`, relies on reliable TUN delivery — no retransmit timers) + route/DNS journal with
rollback and orphan recovery (`session.journal`). Build: `cd windows && make` (mingw-w64; both x64
and `make win32` must stay warning-free; `wWinMain` needs `WINAPI` for the i686 stdcall prototype).
Profiles: `%LOCALAPPDATA%\SimpleProxyWin\profiles.json`. The UI targets Wine-safe rendering:
GDI-drawn icons, no exotic glyphs (←/▶/→ render as tofu without Segoe UI Symbol).

**The wire protocol now has four implementations**: `proxy_client.c`, `proxy_server.c`,
`android/bridge/bridge.go`, and `windows/proto.c` (`sp_dial()`/`sp_relay()`) — protocol edits must
be mirrored in all of them.

TUN ROOT pitfall (fixed 2026-12): every TCP packet the userland stack injects must carry the
**real destination IP as source** (`put_be32(ip+12, s->dstIp)` + pseudo-header to match — the
netstack "masking" trick, same as gVisor in `android/bridge`). With the adapter's own
`10.66.0.2` in src, Windows never matches the packet to the connecting socket's 4-tuple and
silently drops every SYN-ACK/data/FIN: tunnels establish fine (outbound works) but handshakes
never complete — browsers reconnect forever ("network gone" while `Tunnel established` keeps
scrolling). The DNS bridge was immune because it already crafted responses with src = the DNS
server's real address.

TUN restart pitfall (fixed 2026-12): Wintun deletes an adapter ASYNCHRONOUSLY after CloseHandle.
A second `tun_start()` that races the deletion gets `WintunCreateAdapter` 0xB7 or
`CreateUnicastIpAddressEntry` 0x57 ("Адрес не назначен" on stop→start, first start fine).
Mitigation in `windows/tun.c`: `wait_old_adapter_gone()` (polls `ConvertInterfaceAliasToLuid`
until the alias disappears), `purge_stale_tun_addr()` (deletes lingering 10.66.0.2 from any
interface), and bounded retry loops around CreateAdapter/CreateUnicastIpAddressEntry.

TUN pitfall (fixed 2026-12): a fragment check must not test the raw flags+offset field — Windows
sets DF on every unicast packet, so `be16(ip+6)!=0` silently drops ALL traffic (symptom: TUN up,
routes fine, only IGMP/mDNS reach the reader, complete network blackhole). Test MF (0x2000) and
fragment offset (0x1FFF) only; DF (0x4000) is a normal packet. (Cosmetic twin bug there: DF is bit
0x40 of byte **6**; `ip[5]=0x40` clobbers the low IP-ID byte instead.)

TUN DNS-bridge pitfall (fixed 2026-12): **every** consumer of `sp_dial()` must XOR all
post-handshake bytes in both directions — `dns_process()` in `windows/tun.c` sent the DNS-over-TCP
query and read the response as plaintext, so the relay XOR-decoded the query into garbage and its
XOR'd replies never parsed (symptom: tunnels establish, `DNS-поток: dial` logs appear, but no
outcome lines ever print and nothing resolves — "network disappears" while CONNECT mode works).
Bonus bug in the same code: `htons(len)` followed by manual `>>8`/low-byte extraction is a
double byte-swap — write the 2-byte length prefix with explicit shifts.

Testing: do NOT smoke-test under Wine (user instruction — misleading results, e.g. Cyrillic lost
in app.log). Verify via warning-free dual mingw builds (`touch *.c` first — the Makefile has no
header dependency tracking) and real-Windows logs from the user; `SP_BUILD_VERSION` in
`windows/log.h` is stamped into every run's log so builds are identifiable.

## Project-Local Skills

Agent skills for this repository live in `.agents/skills/`:

- `.agents/skills/build-and-run/` — building, running, smoke-testing, and systemd deployment
  of the desktop `proxy_client`/`proxy_server` binaries.
- `.agents/skills/xor-proxy-protocol/` — wire protocol and crypto primitives reference for edits
  that touch the handshake, header format, or relay logic (must be mirrored in
  `android/bridge/bridge.go` too — it implements the same protocol in Go).
- `.agents/skills/android-vpn-app/` — building, installing, debugging, and modifying the Android
  VPN app (`android/`): Go bridge + Gradle/NDK builds, ADB workflow, bridge/JNI architecture,
  tun2socks UDP pump contract.
