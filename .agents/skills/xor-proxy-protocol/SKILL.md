---
name: xor-proxy-protocol
description: Wire-protocol and crypto reference for the simple-proxy XOR tunnel. Use when modifying the client-server handshake, the XOR target header format, the relay logic, or when debugging authentication failures and protocol mismatches between proxy_client, proxy_server, and the Android Go bridge (android/bridge/bridge.go).
---

<objective>
Document the exact wire protocol spoken between `proxy_client` and `proxy_server`, and the
crypto primitives involved, so that edits to one side are mirrored correctly on the others.

There is no shared protocol library. The protocol is implemented three times:
`proxy_client.c`, `proxy_server.c` (deliberate duplication of the small helpers
`xor_data`, port byte packing), and the Android Go bridge `android/bridge/bridge.go`
(`dialTunnel()`/`xorConn`). Any protocol change must be applied symmetrically in ALL THREE.
</objective>

<framing>
- The XOR step is single-byte obfuscation (default `0xAB`), NOT cryptography. Never describe
  the tunnel as "encrypted/secure" in code comments or docs — call it obfuscation.
- The only real authentication is the HMAC-SHA256 challenge/response below.
- All multi-byte integers on the wire are big-endian (network byte order, via `htons`/`ntohs`).
</framing>

<handshake sequence>
Per TCP connection, in this exact order (client initiates the TCP connection):

1. Client connects to server (`REMOTE_PROXY_PORT`, default 7000).
   Code: `connect_to_remote_proxy()` in `proxy_client.c`; `dialTunnel()` in
   `android/bridge/bridge.go` (Android client side).
2. Server → client: 32-byte challenge (random bytes; note: `rand()`-filled, not a CSPRND).
   Code: `handle_connection()` in `proxy_server.c`.
3. Client → server: 32-byte response = `HMAC-SHA256(key = SERVER_PASSWORD, msg = challenge)`.
   Code: `connect_to_remote_proxy()` in `proxy_client.c`; `dialTunnel()` in
   `android/bridge/bridge.go` (stdlib `crypto/hmac` + `crypto/sha256`, byte-compatible
   with `hmac.c`).
4. Server recomputes the HMAC and compares with `memcmp`; on mismatch it logs "Auth failed"
   and closes. On success it logs "Auth OK".
5. Client → server: XOR-obfuscated target header (see below).
6. Server connects to the real target and both sides start the XOR relay (see below).

Failure modes: wrong `-k` secret on either side ⇒ step 4 mismatch; wrong `-x` byte ⇒ header
garbage or invalid `addr_len` at step 5 ("Invalid address length").
</handshake sequence>

<target_header_format>
Sent by `send_xor_header()` (client), parsed by `read_and_process_header()` (server).
The ENTIRE header, including the length byte, is XOR'd with `XOR_KEY`:

```
offset  size            field
0       1               addr_len (hostname length in bytes, 1..255)
1       addr_len        hostname (ASCII, NUL-terminated after XOR-decrypt)
1+addr_len  2           port, big-endian (packed via htons + memcpy)
```

Total wire size: `1 + addr_len + 2` bytes. Constraints: `addr_len` must be `>= 1` and
`<= MAX_HOSTNAME_LEN` (255); port must be `1..65535` (client defaults to 443 when the
browser omits it in CONNECT).
</target_header_format>

<relay phase>
After the header, both connections carry raw byte streams where every chunk is XOR'd with
`XOR_KEY` in transit (XOR is its own inverse, so both directions use the same `xor_data()`):

- Browser ↔ proxy_client: PLAIN (the browser speaks normal HTTP/TLS).
- proxy_client ↔ proxy_server: XOR-obfuscated.
- proxy_server ↔ target: PLAIN.

Relay loops use `select()` on both sockets with `BUFFER_SIZE` = 4096 and must keep
`EINTR` retry handling. The server loop adds a 1-second `select` timeout; the client loop
has no timeout.
</relay phase>

<crypto primitives>
- `sha256.c` / `sha256.h`: SHA-256 by Brad Conte (public domain). Treat as vendored code —
  do not modify.
- `hmac.c` / `hmac.h`: single API
  `void hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len, uint8_t out[32]);`
  Standard RFC 2104 construction (ipad 0x36 / opad 0x5c, 64-byte block; keys longer than
  64 bytes are hashed first).
- Fixed-size socket reads must use the `guaranteed_recv()` pattern (loop until `len` bytes,
  `continue` on `EINTR`, return 0 on peer close, -1 on error) — present in `proxy_server.c`.
</crypto primitives>

<edit rules>
1. Any change to the handshake order, header layout, key derivation, or XOR semantics must be
   mirrored in `proxy_client.c`, `proxy_server.c`, AND `android/bridge/bridge.go`
   (`dialTunnel()`/`xorConn`) in the same commit.
2. Keep `MAX_HOSTNAME_LEN`, `BUFFER_SIZE`, and port endianness consistent across all three
   implementations.
3. Do not log secrets: never print `SERVER_PASSWORD` or full challenges/response HMACs.
4. After editing, rebuild both desktop binaries (`gcc -Wall ...`) and run the smoke test from
   the `build-and-run` skill, plus rebuild the Android bridge (`android/build_bridge.sh`) and
   the APK when the client side changed; a protocol mismatch shows up immediately as
   "Auth failed" or "Invalid address length" in the server log.
5. Known weaknesses to preserve or fix consciously (see AGENTS.md): `rand()`-based challenge,
   non-constant-time `memcmp`, unbounded `strcpy` of `-s` into `char[15]`.
</edit rules>

<success_criteria>
Protocol edits are correct when:
- Both binaries compile warning-free and the client/server pair completes Auth OK, sends a
  valid header, and relays traffic (curl through the proxy works).
- No side contains asymmetric protocol logic (diff the relevant functions across
  `proxy_client.c`, `proxy_server.c`, and `bridge.go`).
- The Android bridge still authenticates and tunnels (logcat `tunnel established to …`
  from tag `SimpleProxyBridge`) whenever its side of the protocol changed.
</success_criteria>
