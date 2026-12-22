---
name: build-and-run
description: Build, run, smoke-test, and deploy the simple-proxy XOR tunnel (proxy_client and proxy_server) from source. Use when asked to compile the project, start the proxy locally or remotely, verify it works with curl, or set up systemd services.
---

<objective>
Provide the exact build, run, and verification commands for the two C programs in this
repository (`proxy_server.c` and `proxy_client.c`), including a local end-to-end smoke test
and production systemd deployment.

There is no Makefile or build system — each binary is compiled directly from its sources.
</objective>

<build>
Compile both programs from the repository root (order of source files does not matter):

```bash
gcc -Wall proxy_server.c sha256.c hmac.c -o proxy_server
gcc -Wall proxy_client.c sha256.c hmac.c -o proxy_client
```

Rules:
- Both binaries MUST be rebuilt whenever shared code (`sha256.c`, `hmac.c`) changes.
- Compilation must stay clean with `-Wall`; treat new warnings as errors to fix.
- Only C standard library + POSIX headers are allowed — no external dependencies.
- Prebuilt binaries `proxy_server` and `proxy_client` are committed artifacts: rebuild them
  after any code change so the repo stays consistent.
</build>

<run>
Server (deploy to remote/public machine, listens for client connections):

```bash
./proxy_server [-x xor-byte] [-l listen-port] [-k secret-key]
# example
./proxy_server -l 7000 -x 0xAB -k testpass
```

Client (runs on the local machine, browser points at it as an HTTP proxy):

```bash
./proxy_client [-s server-host] [-x xor-byte] [-l listen-port] [-k secret-key] [-p server-port]
# example
./proxy_client -s 203.0.113.10 -p 7000 -l 9000 -x 0xAB -k testpass
```

Critical: client and server must use the SAME `-k` (shared secret for HMAC-SHA256 auth) and the
SAME `-x` (XOR obfuscation byte). Mismatches cause auth failure or undecodable headers.

Defaults: server port 7000, client listen port 9000, XOR key 0xAB, password `P@ssw0rd`.
Use `--help` for the usage string of either program.
</run>

<smoke_test>
End-to-end test on a single machine:

```bash
./proxy_server -k testpass -l 7000 &
./proxy_client -k testpass -s 127.0.0.1 -p 7000 -l 9000 &

# Plain HTTP through the tunnel (expect headers back):
curl -x http://127.0.0.1:9000 http://example.com -I

# HTTPS through the tunnel (CONNECT tunneling, expect TLS handshake):
curl -x http://127.0.0.1:9000 -k https://example.com -I

# Negative test — wrong secret must be rejected (server prints "Auth failed", curl fails):
./proxy_client -k wrongpass -s 127.0.0.1 -p 7000 -l 9001 &
curl -x http://127.0.0.1:9001 http://example.com -I

kill %1 %2 %3
```

Success criteria:
- Server logs `Auth OK`, `Sent XOR header for ...`, `Relay started.`
- curl prints the target's HTTP status line.
- With a wrong password the server logs `Auth failed` and the tunnel is not established.
</smoke_test>

<deploy>
For production systemd deployment (units and activation steps), read
`references/systemd-deployment.md` in this skill directory. Summary: two units —
`xor-proxy.service` (remote server) and `http-proxy-client.service` (local client) — managed
with `systemctl daemon-reload && systemctl enable --start <unit>`, logs via `journalctl -u <unit> -f`.
</deploy>

<success_criteria>
The task is done when:
- Both binaries compile with `gcc -Wall` and zero warnings.
- The smoke test passes: curl through the proxy returns the target's response, and a wrong
  password is rejected.
- Rebuilt binaries replace the committed `proxy_server` / `proxy_client` artifacts.
</success_criteria>
