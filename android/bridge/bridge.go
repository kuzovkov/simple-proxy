// Package main implements a c-shared bridge that replaces the broken
// hand-rolled TCP stack in the SimpleProxyVPN Android app.
//
// Architecture:
//
//	TUN fd ──► tun2socks gVisor netstack (real TCP/IP stack)
//	                 │  per-connection DialContext
//	                 ▼
//	         xorProxy ──► HMAC auth + XOR target header + XOR relay
//	                 ▼
//	            proxy_server (VPS:7000) ──► real target
//
// Every outbound tunnel socket is protected via VpnService.protect(fd)
// BEFORE connect(), to avoid a routing loop.
//
// Callback design (fix for the arm64 SIGABRT):
// The C shim must NEVER hand a C function pointer to Go as a Go func value
// (casting a code address to a Go *funcval is undefined behavior). Instead:
//   - Logging: Go calls __android_log_print directly via goBridgeLog()
//     in native.c — no callback, no JNI.
//   - Protect: the pointer is stored in a C global by the C-defined
//     setProtectCallback() (native.c) and only ever dereferenced by the
//     C trampoline goBridgeProtect(), which Go invokes through the
//     normal C ABI.
//
// The C helper layer (setProtectCallback / goBridgeProtect / goBridgeLog)
// lives in native.c + native.h in this package directory, compiled once by
// the go tool and linked into the .so. It is a separate translation unit ON
// PURPOSE: defining externally-linked C functions in the cgo preamble
// produces duplicate-symbol link errors, because cgo compiles the preamble
// into more than one object. Note the preamble below must be pure C with no
// //-style prose: cgo strips // markers and feeds the text to clang.
package main

/*
#cgo LDFLAGS: -llog
#include "native.h"
#include <stdlib.h>
*/
import "C"

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/xjasonlyu/tun2socks/v2/core"
	"github.com/xjasonlyu/tun2socks/v2/core/device/fdbased"
	M "github.com/xjasonlyu/tun2socks/v2/metadata"
	"github.com/xjasonlyu/tun2socks/v2/tunnel"
)

func netipToNetIP(addr netip.Addr) net.IP {
	return net.IP(addr.AsSlice())
}

// ---------------------------------------------------------------------------
// Logging (direct via cgo -> __android_log_print, no JNI involved)
// ---------------------------------------------------------------------------

func logWrite(level C.int, format string, args ...interface{}) {
	cstr := C.CString(fmt.Sprintf(format, args...))
	defer C.free(unsafe.Pointer(cstr))
	C.goBridgeLog(level, cstr)
}

func logInfo(format string, args ...interface{})  { logWrite(0, format, args...) }
func logError(format string, args ...interface{}) { logWrite(1, format, args...) }

// ---------------------------------------------------------------------------
// Socket protection (C trampoline; pointer never crosses into Go land)
// ---------------------------------------------------------------------------

// tunnelDialer dials VPS sockets with the fd protected BEFORE connect(),
// so the tunnel never routes through the VPN interface itself.
var tunnelDialer = &net.Dialer{
	Timeout: 10 * time.Second,
	Control: protectBeforeConnect,
}

// protectBeforeConnect is the net.Dialer.Control hook: it runs after socket
// creation but before connect(), which is exactly when VpnService.protect()
// must be called.
func protectBeforeConnect(network, address string, raw syscall.RawConn) error {
	var perr error
	if err := raw.Control(func(fd uintptr) {
		if C.goBridgeProtect(C.int(fd)) == 0 {
			perr = fmt.Errorf("protect(fd=%d) failed", fd)
		}
	}); err != nil {
		return err
	}
	return perr
}

// ---------------------------------------------------------------------------
// XOR tunnel configuration (set from JNI before StartEngine)
// ---------------------------------------------------------------------------

var (
	cfgMu       sync.Mutex
	cfgServerIP string
	cfgPort     int
	cfgPassword string
	cfgXORKey   byte
)

//export setTunnelConfig
func setTunnelConfig(serverIP *C.char, port C.int, password *C.char, xorKey C.uchar) {
	cfgMu.Lock()
	defer cfgMu.Unlock()
	cfgServerIP = C.GoString(serverIP)
	cfgPort = int(port)
	cfgPassword = C.GoString(password)
	cfgXORKey = byte(xorKey)
}

// ---------------------------------------------------------------------------
// XOR protocol helpers (mirror proxy_client.c / simpleproxy_vpn.c)
// ---------------------------------------------------------------------------

func xorData(data []byte, key byte) {
	for i := range data {
		data[i] ^= key
	}
}

// guaranteedRecv reads exactly len(buf) bytes, retrying on EINTR / partial reads.
func guaranteedRecv(conn net.Conn, buf []byte) error {
	total := 0
	for total < len(buf) {
		n, err := conn.Read(buf[total:])
		if err != nil {
			if errors.Is(err, io.EOF) && total == 0 {
				return errors.New("connection closed by peer")
			}
			if err == io.EOF {
				return io.ErrUnexpectedEOF
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				return err
			}
			return err
		}
		if n == 0 {
			return errors.New("zero-byte read")
		}
		total += n
	}
	return nil
}

// guaranteedWrite writes all of buf.
func guaranteedWrite(conn net.Conn, buf []byte) error {
	total := 0
	for total < len(buf) {
		n, err := conn.Write(buf[total:])
		if err != nil {
			return err
		}
		total += n
	}
	return nil
}

// dialTunnel establishes an authenticated XOR tunnel to the VPS for target host:port.
// It performs: TCP connect (with protect) -> receive 32-byte challenge -> send HMAC
// -> send XOR target header. The returned conn carries raw (XOR-encrypted) bytes.
func dialTunnel(targetHost string, targetPort uint16) (net.Conn, error) {
	cfgMu.Lock()
	serverIP := cfgServerIP
	port := cfgPort
	password := cfgPassword
	xorKey := cfgXORKey
	cfgMu.Unlock()

	if serverIP == "" {
		return nil, errors.New("tunnel config not set")
	}

	addr := net.JoinHostPort(serverIP, fmt.Sprintf("%d", port))
	// The dialer's Control hook protects the fd before connect() — that is
	// the routing-loop guard; no post-dial protect dance is needed.
	conn, err := tunnelDialer.Dial("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("dial VPS: %w", err)
	}

	// 1. Receive 32-byte challenge from server.
	challenge := make([]byte, 32)
	if err := guaranteedRecv(conn, challenge); err != nil {
		conn.Close()
		return nil, fmt.Errorf("receive challenge: %w", err)
	}

	// 2. Compute HMAC-SHA256(password, challenge) and send it.
	mac := hmac.New(sha256.New, []byte(password))
	mac.Write(challenge)
	hmacSum := mac.Sum(nil)
	if _, err := conn.Write(hmacSum); err != nil {
		conn.Close()
		return nil, fmt.Errorf("send HMAC: %w", err)
	}

	// 3. Build and send the XOR-obfuscated target header:
	//    [len:1][host:len][port:2 big-endian], all XOR'd with xorKey.
	hostLen := len(targetHost)
	if hostLen <= 0 || hostLen > 255 {
		conn.Close()
		return nil, fmt.Errorf("invalid host length %d", hostLen)
	}
	header := make([]byte, 0, 1+hostLen+2)
	header = append(header, byte(hostLen))
	header = append(header, targetHost...)
	header = append(header, byte(targetPort>>8), byte(targetPort&0xFF))
	xorData(header, xorKey)
	if err := guaranteedWrite(conn, header); err != nil {
		conn.Close()
		return nil, fmt.Errorf("send XOR header: %w", err)
	}

	logInfo("tunnel established to %s:%d via %s", targetHost, targetPort, addr)
	return &xorConn{Conn: conn, key: xorKey}, nil
}

// xorConn wraps a tunnel conn and XOR-encrypts/decrypts on every Read/Write,
// exactly like the relay loop in proxy_client.c.
type xorConn struct {
	net.Conn
	key byte
}

func (c *xorConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		xorData(b[:n], c.key)
	}
	return n, err
}

func (c *xorConn) Write(b []byte) (int, error) {
	buf := make([]byte, len(b))
	copy(buf, b)
	xorData(buf, c.key)
	return c.Conn.Write(buf)
}

// ---------------------------------------------------------------------------
// Custom proxy.Proxy: dials every connection through the XOR tunnel.
// ---------------------------------------------------------------------------

type xorProxy struct{}

func (p *xorProxy) DialContext(ctx context.Context, md *M.Metadata) (net.Conn, error) {
	host := md.DstIP.String()
	port := md.DstPort
	// Cancel the dial if the context expires (tun2socks sets a connect timeout).
	done := make(chan error, 1)
	var conn net.Conn
	go func() {
		c, err := dialTunnel(host, port)
		if err == nil && ctx.Err() != nil {
			// Context expired while the dial completed: don't leak the tunnel.
			c.Close()
			err = ctx.Err()
		}
		conn = c
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			return nil, err
		}
		return conn, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (p *xorProxy) DialUDP(md *M.Metadata) (net.PacketConn, error) {
	// The XOR relay is TCP-only. For DNS (port 53), bridge UDP to TCP via
	// a dedicated tunnel. Other UDP is rejected (apps fall back to TCP).
	if md.DstPort == 53 {
		return newDNSOverTCPConn(md), nil
	}
	return nil, fmt.Errorf("UDP not supported (TCP-only relay)")
}

// dnsOverTCPConn bridges DNS UDP queries to DNS-over-TCP through the XOR tunnel.
//
// Contract imposed by tun2socks tunnel/udp.go pipePacket(): it runs TWO pump
// goroutines over this PacketConn — origin->remote (ReadFrom the TUN conn,
// WriteTo us) and remote->origin (ReadFrom us, WriteTo the TUN conn). The
// remote->origin pump starts BEFORE any query has been written, so ReadFrom
// MUST block (honoring the read deadline) instead of erroring when nothing
// is queued: any plain error permanently kills that pump and every DNS
// response then sits in our queue unread — the app never hears back and the
// phone reports "no internet".
//
// Accordingly: WriteTo copies the query and runs the DoT exchange
// asynchronously (queries in parallel, responses queued); ReadFrom waits on
// the queue, a deadline timer (returning os.ErrDeadlineExceeded, which
// tun2socks treats as idle-shutdown) or Close (returning io.EOF).
type dnsOverTCPConn struct {
	md        *M.Metadata
	pending   chan []byte
	closed    chan struct{}
	closeOnce sync.Once

	mu           sync.Mutex
	readDeadline time.Time
}

// dnsSem caps the number of concurrent DoT exchanges (each opens a fresh
// authenticated tunnel to the VPS).
var dnsSem = make(chan struct{}, 8)

func newDNSOverTCPConn(md *M.Metadata) *dnsOverTCPConn {
	return &dnsOverTCPConn{
		md:      md,
		pending: make(chan []byte, 16),
		closed:  make(chan struct{}),
	}
}

func (c *dnsOverTCPConn) remoteAddr() *net.UDPAddr {
	return &net.UDPAddr{IP: netipToNetIP(c.md.DstIP), Port: int(c.md.DstPort)}
}

func (c *dnsOverTCPConn) ReadFrom(b []byte) (int, net.Addr, error) {
	remote := c.remoteAddr()

	// Fast path: a response is already queued.
	select {
	case msg := <-c.pending:
		return copy(b, msg), remote, nil
	default:
	}

	c.mu.Lock()
	dl := c.readDeadline
	c.mu.Unlock()

	var timerC <-chan time.Time
	if !dl.IsZero() {
		if d := time.Until(dl); d > 0 {
			timer := time.NewTimer(d)
			defer timer.Stop()
			timerC = timer.C
		} else {
			// Deadline already expired and queue is empty: report the
			// timeout so tun2socks closes the idle flow cleanly.
			return 0, remote, os.ErrDeadlineExceeded
		}
	}

	select {
	case msg := <-c.pending:
		return copy(b, msg), remote, nil
	case <-timerC:
		return 0, remote, os.ErrDeadlineExceeded
	case <-c.closed:
		return 0, nil, io.EOF
	}
}

func (c *dnsOverTCPConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	select {
	case <-c.closed:
		return 0, io.ErrClosedPipe
	default:
	}
	query := make([]byte, len(b))
	copy(query, b)
	go c.exchange(query)
	return len(b), nil
}

// exchange performs one DNS-over-TCP round trip through a fresh tunnel and
// queues the response for ReadFrom. Runs on its own goroutine per query.
func (c *dnsOverTCPConn) exchange(query []byte) {
	select {
	case dnsSem <- struct{}{}:
		defer func() { <-dnsSem }()
	case <-c.closed:
		return
	}

	conn, err := dialTunnel(c.md.DstIP.String(), 53)
	if err != nil {
		logError("DNS tunnel dial failed: %v", err)
		return
	}
	defer conn.Close()

	// Bound the whole exchange so a stalled VPS/target cannot leak this
	// goroutine and the tunnel socket forever.
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	// DNS-over-TCP requires a 2-byte length prefix before the query.
	queryLen := uint16(len(query))
	framed := make([]byte, 2+len(query))
	framed[0] = byte(queryLen >> 8)
	framed[1] = byte(queryLen & 0xFF)
	copy(framed[2:], query)

	if _, err := conn.Write(framed); err != nil {
		logError("DNS query write failed: %v", err)
		return
	}

	// Read the response length prefix (2 bytes).
	lenBuf := make([]byte, 2)
	if _, err := io.ReadFull(conn, lenBuf); err != nil {
		logError("DNS response length read failed: %v", err)
		return
	}
	respLen := int(lenBuf[0])<<8 | int(lenBuf[1])
	if respLen == 0 || respLen > 4096 {
		logError("DNS response bad length: %d", respLen)
		return
	}

	// Read the DNS response.
	respBuf := make([]byte, respLen)
	if _, err := io.ReadFull(conn, respBuf); err != nil {
		logError("DNS response read failed: %v", err)
		return
	}

	// Queue the response; if full, drop the oldest and retry once.
	select {
	case c.pending <- respBuf:
		return
	case <-c.closed:
		return
	default:
	}
	select {
	case <-c.pending:
	default:
	}
	select {
	case c.pending <- respBuf:
	case <-c.closed:
	default:
	}
}

func (c *dnsOverTCPConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

func (c *dnsOverTCPConn) LocalAddr() net.Addr  { return &net.UDPAddr{} }
func (c *dnsOverTCPConn) RemoteAddr() net.Addr { return c.remoteAddr() }
func (c *dnsOverTCPConn) SetDeadline(t time.Time) error      { return c.SetReadDeadline(t) }
func (c *dnsOverTCPConn) SetWriteDeadline(t time.Time) error { return nil }
func (c *dnsOverTCPConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.mu.Unlock()
	return nil
}

// ---------------------------------------------------------------------------
// Engine lifecycle
// ---------------------------------------------------------------------------

var (
	engineMu sync.Mutex
	stack    interface{ Close(); Wait() }
)

//export StartEngine
func StartEngine(tunFd C.int, mtu C.int) C.int {
	engineMu.Lock()
	defer engineMu.Unlock()

	if stack != nil {
		logError("engine already running")
		return -1
	}

	// Open the fd-based TUN device (no ethernet header, TUN mode).
	dev, err := fdbased.Open(fmt.Sprintf("%d", int(tunFd)), uint32(mtu), 0)
	if err != nil {
		logError("open TUN fd: %v", err)
		return -1
	}

	// Set our XOR tunnel as the global transport proxy.
	tunnel.T().SetProxy(&xorProxy{})

	// Build the gVisor netstack bound to the TUN device.
	s, err := core.CreateStack(&core.Config{
		LinkEndpoint:     dev,
		TransportHandler: tunnel.T(),
	})
	if err != nil {
		logError("create stack: %v", err)
		dev.Close()
		return -1
	}

	stack = s
	logInfo("tun2socks engine started (fd=%d, mtu=%d)", int(tunFd), int(mtu))
	return 0
}

//export StopEngine
func StopEngine() {
	engineMu.Lock()
	defer engineMu.Unlock()

	if stack != nil {
		stack.Close()
		stack.Wait()
		stack = nil
		logInfo("tun2socks engine stopped")
	}
}

func main() {}