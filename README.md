# tunnel

[![Go Reference](https://pkg.go.dev/badge/github.com/malivvan/tunnel.svg)](https://pkg.go.dev/github.com/malivvan/tunnel)
![Go](https://img.shields.io/badge/go-1.27.3%2B-00ADD8?logo=go)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Server](https://img.shields.io/badge/server-no%20net%2Fhttp-success)

`github.com/malivvan/tunnel` implements minimal, self-contained, bidirectional
multiplexed network tunnels over WebSocket connections whose client side mimics
browser TLS fingerprints. The WebSocket, TLS and browser-profile components are
implemented under `internal/`, cryptographic primitives use
`golang.org/x/crypto`, and tunnel packets are optionally compressed by the
internal block codec in `internal/compress`.

Each tunnel is a single connection carrying:

- a post-quantum hybrid handshake: **X25519 + ML-KEM-768**;
- an authenticated encrypted transport using **XChaCha20-Poly1305**;
- a **stream multiplexer** with flow-controlled streams (`SYN`, `FIN`, `PSH`,
  `NOP`, `UPD` frames);
- always-on heartbeats with a **10s minimum interval** to detect broken peers
  and remote closure promptly.

There is no gRPC support. Every multiplexed stream is a `net.Conn`, so
[`github.com/malivvan/binco`](https://github.com/malivvan/binco)'s `rpc`
package runs directly over a tunnel.

## Contents

- [Features](#features)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Examples](#examples)
  - [Server over TLS without net/http](#server-over-tls-without-nethttp)
  - [Client with browser fingerprint and options](#client-with-browser-fingerprint-and-options)
  - [Multiplexed raw streams](#multiplexed-raw-streams)
  - [Server-originated streams](#server-originated-streams)
  - [Stream deadlines and half-close](#stream-deadlines-and-half-close)
  - [Per-tunnel handler](#per-tunnel-handler)
  - [WebSocket server over a custom listener or RWC](#websocket-server-over-a-custom-listener-or-rwc)
  - [Raw tunnel over any io.ReadWriteCloser](#raw-tunnel-over-any-ioreadwritecloser)
  - [NetConn adapter](#netconn-adapter)
  - [WebSocket over an existing connection](#websocket-over-an-existing-connection)
  - [ListenAndServe convenience](#listenandserve-convenience)
  - [Unix domain sockets](#unix-domain-sockets)
  - [binco rpc](#binco-rpc)
  - [Options reference](#options-reference)
  - [js/wasm](#jswasm)
- [Protocol and security](#protocol-and-security)
- [API overview](#api-overview)
- [Testing and CI](#testing-and-ci)
- [License](#license)

## Features

- **Self-contained implementation**: the WebSocket, TLS and browser-profile
  components are built into `internal/`; cryptographic primitives use
  `golang.org/x/crypto`, and the only other external module dependency is the
  `binco` rpc integration.
- **Browser-mimicking WebSocket client on every platform**: on native
  platforms the internal `profiles` and `tls` packages provide TLS ClientHello
  fingerprints (Chrome, Firefox, Safari, iOS) and the upgrade request uses the
  browser's WebSocket header order. On js/wasm the host browser's native
  WebSocket supplies its genuine browser fingerprint and handshake headers.
- **WebSocket server without `net/http`**: `(*Server).ServeConn` upgrades raw
  connections with the internal WebSocket implementation, over raw TCP or the
  internal TLS listener.
- **Unix domain sockets**: on platforms with Unix socket support,
  `WithUnixSocket`/`DialUnix` connect `Dial` and `DialRPC` through a socket,
  and `ListenAndServeUnix` or a `unix://` address serves over one. Both plain
  `ws://` and TLS `wss://` tunnels work, and `ErrUnsupported` is returned where
  Unix sockets are unavailable.
- **Internal block compression**: tunnel packets are optionally compressed with
  the block codec in `internal/compress` (block level, fastest level) whenever
  that reduces their size. No other compression library is used.
- **Hybrid key exchange**: ephemeral X25519 plus ML-KEM-768 (FIPS 203),
  combined with HKDF-SHA256 over the handshake transcript and optional PSK
  mixing.
- **XChaCha20-Poly1305** per direction with monotonic message-sequence nonces
  and in-place decryption / reusable write buffers.
- **Stream multiplexer**: `SYN`, `FIN`, `PSH`, `NOP`, `UPD` frames, per-stream
  sliding-window flow control, session receive-buffer bound and half-close
  support. Traffic shaping, the slab allocator and protocol v1 are
  intentionally omitted.
- **Arbitrary transports**: create tunnels over anything from an
  `io.ReadWriteCloser` to a `net.Conn` using `NewClient`, `NewServerConn`,
  `DialConn`, `Server.ServeConn` or `(*Server).NewTunnel`. `NetConn` adapts a
  plain RWC to `net.Conn`, delegating or emulating deadlines and supplying
  addresses even when the underlying value has neither.
- **Hardened close and disconnect detection**: heartbeats are always enabled
  (`MinKeepAliveInterval = 10s`, default timeout 20s); stream and tunnel
  `Close` paths are bounded, non-blocking on stalled transports, and unblock
  all pending readers/writers. Malformed frames, oversized windows and bad
  handshakes close the session safely.
- **binco rpc integration**: `*Tunnel` and `*Server` implement `net.Listener`,
  `(*Tunnel).Dialer` returns an `rpc.DialerFunc`, and `DialRPC`/`ServeRPC`
  helpers are provided.
- **js/wasm**: the same client API on `GOOS=js GOARCH=wasm` using the host
  browser's native WebSocket; server methods return `ErrUnsupported`.

## Installation

```sh
go get github.com/malivvan/tunnel
```

## Quick start

```go
// Server
srv := tunnel.NewServer(
	tunnel.WithServerConfig(tunnel.DefaultConfig()),
	tunnel.WithServerPSK([]byte("change-me")),
)
go func() {
	if err := srv.ListenAndServe(":443", mustTLSConfig()); err != nil {
		log.Println(err)
	}
}()
for {
	stream, err := srv.Accept()
	if err != nil {
		break
	}
	go func(c net.Conn) {
		defer c.Close()
		_, _ = io.Copy(c, c)
	}(stream)
}
```

```go
// Client
tun, err := tunnel.Dial(ctx, "wss://example.com/tunnel",
	tunnel.WithProfile("chrome_150"),
	tunnel.WithPSK([]byte("change-me")),
)
if err != nil {
	log.Fatal(err)
}
defer tun.Close()

stream, err := tun.Open()
if err != nil {
	log.Fatal(err)
}
defer stream.Close()
_, _ = stream.Write([]byte("hello"))
```

## Examples

All examples assume `ctx` is a `context.Context` with a reasonable timeout.

### Server over TLS without net/http

```go
package main

import (
	"io"
	"log"
	"net"

	"github.com/malivvan/tunnel"
)

func main() {
	srv := tunnel.NewServer(
		tunnel.WithServerConfig(tunnel.DefaultConfig()),
		tunnel.WithServerPSK([]byte("change-me")),
	)

	rawLn, err := net.Listen("tcp", ":443")
	if err != nil {
		log.Fatal(err)
	}
	// Terminate TLS with the internal TLS implementation; no net/http is involved.
	ln := tunnel.NewTLSListener(rawLn, mustTLSConfig())
	go func() {
		if err := srv.Serve(ln); err != nil {
			log.Println(err)
		}
	}()

	for {
		conn, err := srv.Accept() // ordinary net.Conn
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			_, _ = io.Copy(c, c)
		}(conn)
	}
}
```

### Client with browser fingerprint and options

```go
tun, err := tunnel.Dial(ctx, "wss://example.com/tunnel",
	tunnel.WithProfile("chrome_150"), // or "firefox_147", "safari_16_0", ...
	tunnel.WithPSK([]byte("change-me")),
	tunnel.WithInsecureSkipVerify(), // e.g. local self-signed servers
	tunnel.WithHeader("Origin", "https://example.com"),
	tunnel.WithHandshakeTimeout(10*time.Second),
)
if err != nil {
	log.Fatal(err)
}
defer tun.Close()
```

Use `WithTLSConfig` to supply a custom root CA pool or client certificates.
TLS types are exported by this package as `TLSConfig`, `TLSCertificate`,
`NewTLSListener`, `NewTLSServerConn`, `LoadX509KeyPair` and `X509KeyPair`:

```go
roots := x509.NewCertPool()
roots.AppendCertsFromPEM(caPEM)

tun, err := tunnel.Dial(ctx, "wss://example.com/tunnel",
	tunnel.WithProfile("chrome_133"),
	tunnel.WithTLSConfig(&tunnel.TLSConfig{RootCAs: roots, ServerName: "example.com"}),
)
```

### Multiplexed raw streams

Both ends can open and accept streams over the same tunnel concurrently:

```go
// Client opens many streams; each is an independent net.Conn.
var wg sync.WaitGroup
for i := 0; i < 8; i++ {
	wg.Add(1)
	go func(n int) {
		defer wg.Done()
		stream, err := tun.Open()
		if err != nil {
			return
		}
		defer stream.Close()
		_, _ = fmt.Fprintf(stream, "request %d", n)
		resp, _ := io.ReadAll(stream)
		log.Printf("%d -> %s", n, resp)
	}(i)
}
wg.Wait()
```

```go
// Server handles every accepted stream from all tunnels.
for {
	stream, err := srv.Accept()
	if err != nil {
		return
	}
	go handleStream(stream)
}
```

### Server-originated streams

A client or server can also accept streams opened by the peer:

```go
// Server opens a stream to the connected client.
func (h *handler) onTunnel(tun *tunnel.Tunnel) {
	stream, err := tun.Open()
	if err != nil {
		return
	}
	defer stream.Close()
	_, _ = stream.Write([]byte("server push"))
}
```

```go
// Client accepts streams opened by the server.
go func() {
	for {
		stream, err := tun.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			data, _ := io.ReadAll(c)
			log.Printf("server sent: %s", data)
		}(stream)
	}
}()
```

### Stream deadlines and half-close

Streams implement `net.Conn` deadlines and TCP-style `CloseWrite`
half-close:

```go
stream, _ := tun.Open()
defer stream.Close()

if err := stream.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
	log.Fatal(err)
}
if _, err := stream.Write([]byte("request")); err != nil {
	log.Fatal(err)
}
if half, ok := stream.(interface{ CloseWrite() error }); ok {
	if err := half.CloseWrite(); err != nil {
		log.Fatal(err)
	}
}
response, err := io.ReadAll(stream) // EOF after the peer half-closes
```

### Per-tunnel handler

Use `WithTunnelHandler` to own each tunnel instead of relying on
`Server.Accept`:

```go
srv := tunnel.NewServer(
	tunnel.WithServerConfig(tunnel.DefaultConfig()),
	tunnel.WithServerPSK([]byte("change-me")),
	tunnel.WithTunnelHandler(func(tun *tunnel.Tunnel) {
		for {
			stream, err := tun.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(stream)
		}
	}),
)
go srv.Serve(ln)
```

### WebSocket server over a custom listener or RWC

`Server.ServeConn` accepts anything from `io.ReadWriteCloser` to `net.Conn`:

```go
// From a raw TCP listener wrapped in TLS:
go func() {
	for {
		conn, err := rawLn.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			_ = srv.ServeConn(tunnel.NewTLSServerConn(c, mustTLSConfig()))
		}(conn)
	}
}()

// Or pass a plain io.ReadWriteCloser directly:
srv.ServeConn(myRWC)
```

### Raw tunnel over any io.ReadWriteCloser

Construct an encrypted multiplexed tunnel directly over any established
connection without a WebSocket upgrade (useful for custom transports, in-memory
pipes and tests):

```go
// Client and server sides over a net.Pipe (or any io.ReadWriteCloser).
clientConn, serverConn := net.Pipe()
clientCh := make(chan *tunnel.Tunnel, 1)
serverCh := make(chan *tunnel.Tunnel, 1)
go func() {
	t, err := tunnel.NewServerConn(serverConn,
		tunnel.WithServerConfig(tunnel.DefaultConfig()))
	if err == nil {
		serverCh <- t
	}
}()
go func() {
	t, err := tunnel.NewClient(clientConn,
		tunnel.WithConfig(tunnel.DefaultConfig()))
	if err == nil {
		clientCh <- t
	}
}()
clientTun := <-clientCh
serverTun := <-serverCh
```

A configured `Server` can build a raw server-role tunnel with `NewTunnel`:

```go
tun, err := srv.NewTunnel(rwc)
if err != nil {
	log.Fatal(err)
}
```

### NetConn adapter

`NetConn` turns any `io.ReadWriteCloser` into a `net.Conn`:

```go
// Delegates LocalAddr/RemoteAddr and deadline methods when available;
// falls back to non-nil addresses and emulated deadlines otherwise.
nc := tunnel.NetConn(rwc)

// Expired emulated deadlines close the underlying connection to interrupt
// blocked I/O and report os.ErrDeadlineExceeded.
_ = nc.SetReadDeadline(time.Now().Add(time.Second))
```

### WebSocket over an existing connection

`DialConn` performs the browser-fingerprinted WebSocket upgrade and tunnel
handshake over an already connected `io.ReadWriteCloser` or `net.Conn`:

```go
rawConn, err := dialer.DialContext(ctx, "tcp", "example.com:443")
if err != nil {
	log.Fatal(err)
}
tun, err := tunnel.DialConn(ctx, rawConn, "wss://example.com/tunnel",
	tunnel.WithProfile("chrome_150"),
	tunnel.WithPSK([]byte("change-me")),
)
if err != nil {
	log.Fatal(err) // transports are closed on handshake failure
}
defer tun.Close()
```

For `wss://` and `https://` URLs the provided connection is wrapped with the
selected TLS ClientHello before the WebSocket upgrade.

### ListenAndServe convenience

```go
srv := tunnel.NewServer(
	tunnel.WithServerConfig(tunnel.DefaultConfig()),
	tunnel.WithServerPSK([]byte("change-me")),
)
// tlsConfig may be nil for plain ws://.
if err := srv.ListenAndServe(":443", mustTLSConfig()); err != nil {
	log.Println(err)
}
```

### Unix domain sockets

On Unix-like platforms and Windows builds with Unix socket support, the same
tunnels can run over a Unix domain socket:

```go
srv := tunnel.NewServer(
	tunnel.WithServerConfig(tunnel.DefaultConfig()),
	tunnel.WithServerPSK([]byte("change-me")),
)
// Serve plain ws:// tunnels over a socket.
go func() {
	if err := srv.ListenAndServeUnix("/run/tunnel.sock", nil); err != nil {
		log.Println(err)
	}
}()

tun, err := tunnel.Dial(ctx, "ws://tunnel.test/tunnel",
	tunnel.WithUnixSocket("/run/tunnel.sock"),
	tunnel.WithPSK([]byte("change-me")),
)
if err != nil {
	log.Fatal(err)
}
defer tun.Close()
```

TLS works over Unix sockets as well by passing a `TLSConfig` to the server and
using a `wss://` URL on the client:

```go
go func() {
	_ = srv.ListenAndServeUnix("/run/tunnel.sock", mustTLSConfig())
}()

tun, err := tunnel.Dial(ctx, "wss://tunnel.test/tunnel",
	tunnel.WithUnixSocket("/run/tunnel.sock"),
	tunnel.WithProfile("chrome_150"),
	tunnel.WithTLSConfig(&tunnel.TLSConfig{ServerName: "tunnel.test"}),
)
```

Convenience forms are also available:

```go
go srv.ListenAndServe("unix:///run/tunnel.sock", mustTLSConfig())
tun, err := tunnel.DialUnix(ctx, "/run/tunnel.sock", "wss://tunnel.test/tunnel")
```

The URL still supplies the WebSocket request path, `Host` header and TLS
server name. A stale socket file left at the path is replaced on startup, an
existing non-socket file is rejected, and the socket is removed when the
server closes. For an already connected Unix socket, use `DialConn`,
`NewClient`/`NewServerConn`, or `Server.ServeConn` directly. On platforms
without Unix domain socket support these entry points return an error wrapping
`ErrUnsupported`.

### binco rpc

Serve `binco/rpc` on streams from all tunnels with `*Server` (or on streams
from one tunnel with `*Tunnel`):

```go
rpcServer := rpc.NewServer()
rpcServer.Handler.Handle("Echo", func(ctx *rpc.Request) {
	var v string
	if err := ctx.Bind(&v); err != nil {
		ctx.Error(err)
		return
	}
	ctx.Write("echo: " + v)
})

// Server implements net.Listener, so either form works:
go rpcServer.Serve(tunnelServer)          // tunnelServer is *tunnel.Server
// or:
go tunnelServer.ServeRPC(rpcServer)
```

Connect with `DialRPC`:

```go
client, tun, err := tunnel.DialRPC(ctx, "wss://example.com/tunnel", nil,
	tunnel.WithProfile("chrome_150"),
	tunnel.WithPSK([]byte("change-me")),
)
if err != nil {
	log.Fatal(err)
}
defer tun.Close()
defer client.Stop()

var rsp string
if err := client.Call("Echo", "hello", &rsp, 5*time.Second); err != nil {
	log.Fatal(err)
}
log.Println(rsp)
```

Multiple rpc clients can share one tunnel; each `Dialer()` call opens a fresh
stream, so `rpc.Client` reconnects do not redo the tunnel handshake:

```go
client1, err := rpc.NewClient(tun.Dialer(), clientHandler)
client2, err := rpc.NewClient(tun.Dialer())
```

On a single accepted tunnel, serve rpc with `tun.ServeRPC`:

```go
srv := tunnel.NewServer(tunnel.WithTunnelHandler(func(tun *tunnel.Tunnel) {
	_ = tun.ServeRPC(rpcServer)
}))
```

### Options reference

```go
// Dial / DialConn / NewClient / DialRPC options
tunnel.WithConfig(cfg)              // framing/multiplexer/heartbeat configuration
tunnel.WithPSK(psk)                 // mix a pre-shared key into the handshake
tunnel.WithProfile("chrome_150")    // chrome_150/chrome_133/firefox_147/safari_16_0/safari_ios_18_0
tunnel.WithInsecureSkipVerify()     // skip TLS verification (browser-managed on js/wasm)
tunnel.WithTLSConfig(tlsConfig)     // base TLS config (browser-managed on js/wasm)
tunnel.WithHeader(key, value)       // extra WebSocket upgrade header (repeatable; browser-managed on js/wasm)
tunnel.WithUnixSocket(path)         // connect through a Unix domain socket (Dial/DialRPC)
tunnel.WithHandshakeTimeout(d)      // bound the post-WebSocket handshake

// Server / NewServerConn / NewTunnel options
tunnel.WithServerConfig(cfg)
tunnel.WithServerPSK(psk)
tunnel.WithOriginPatterns("example.com", "*.example.org")
tunnel.WithAllowAnyOrigin()
tunnel.WithTunnelHandler(func(*tunnel.Tunnel))
```

### js/wasm

On `GOOS=js GOARCH=wasm` the host browser owns the WebSocket transport and
supplies its genuine browser TLS fingerprint and handshake headers. The public
client API is identical to native platforms:

```go
tun, err := tunnel.Dial(ctx, "wss://example.com/tunnel")
if err != nil {
	log.Fatal(err)
}
stream, err := tun.Open()

client, tun, err := tunnel.DialRPC(ctx, "wss://example.com/tunnel", nil)
```

The hybrid handshake, XChaCha20-Poly1305 encryption and stream multiplexing run
unchanged in WebAssembly. `DialConn`, `WithUnixSocket`, `ListenAndServeUnix`
and server methods exist with matching signatures and return `ErrUnsupported`
on js/wasm.

```sh
GOOS=js GOARCH=wasm go build ./...
```

## Protocol and security

1. After the WebSocket upgrade, the client sends a binary message:
   `version(1) | X25519 pub(32) | ML-KEM-768 ek(1184) | client random(16)`.
2. The server replies:
   `version(1) | X25519 pub(32) | ML-KEM-768 ct(1088) | server random(16)`.
3. Both sides derive `c2s` and `s2c` 32-byte keys using
   `HKDF-SHA256(X25519 share || ML-KEM share [|| PSK], salt=SHA-256(hello1||hello2))`
   with both random values bound into the info string.
4. Each direction encrypts every packet with XChaCha20-Poly1305 using a nonce
   of 16 zero bytes plus a big-endian 64-bit sequence number. WebSocket
   transports use binary messages; raw RWC transports use a 4-byte big-endian
   length prefix.
5. Each packet plaintext starts with a one-byte compression flag (`0` raw,
   `1` compressed) followed by the payload. Compressible chunks are encoded
   with the internal block codec (`LevelFastest`) whenever that is smaller than
   the original bytes.
6. The decrypted stream carries stream multiplexer frames (8-byte header:
   `version|cmd|length(uint16 LE)|streamID(uint32 LE)`).

Security notes: the tunnel encryption is independent of transport TLS and can
be authenticated further with `WithPSK`/`WithServerPSK`. A mismatched PSK
causes packet authentication to fail on the first encrypted frame. The server
verifies WebSocket origins by default; use `WithOriginPatterns` or
`WithAllowAnyOrigin` to adjust that policy. Unix domain sockets carry the same
WebSocket upgrade, hybrid handshake and encrypted tunnel layers; restrict
access with filesystem permissions on the socket path.

## API overview

| API | Purpose |
|-----|---------|
| `Dial(ctx, url, opts...)` | Dial a WebSocket tunnel over TCP, or over a Unix socket with `WithUnixSocket` (browser-mimicking on native platforms; native browser WebSocket on js/wasm). |
| `DialUnix(ctx, socketPath, url, opts...)` | Connect to a tunnel server listening on a Unix domain socket. |
| `DialConn(ctx, rwc, url, opts...)` | WebSocket + tunnel handshake over an existing connection, including a Unix socket connection (native platforms). |
| `NewClient(rwc, opts...)` | Raw client tunnel over any `io.ReadWriteCloser` / `net.Conn`. |
| `NewServerConn(rwc, opts...)` | Raw server tunnel over any `io.ReadWriteCloser` / `net.Conn`. |
| `NewServer(opts...)` | Create a `net.Listener`-compatible tunnel server. |
| `NetConn(rwc)` | Adapt an RWC to `net.Conn` with dynamic deadline/address support. |
| `Tunnel.Open()` / `Tunnel.Accept()` | Open or accept a multiplexed stream (`net.Conn`). |
| `Tunnel.Dialer()` / `DialRPC(...)` | Use a tunnel with `binco/rpc`. |
| `Server.Serve`, `ServeConn`, `ListenAndServe` | Accept raw connections and upgrade them to tunnels; `ListenAndServe` also accepts `unix://` addresses. |
| `Server.ListenAndServeUnix(path, tlsConfig)` | Listen on a Unix domain socket and serve tunnels. |
| `WithUnixSocket(path)` | Dial option: connect `Dial`/`DialRPC` through a Unix domain socket. |
| `Server.NewTunnel(rwc)` | Build a raw server-role tunnel with the server's configuration. |
| `Server.Accept` / `Tunnel.Accept` | `net.Listener.Accept` over tunnel streams. |

## Testing and CI

```sh
go test ./...
go test -race ./...
go test -cover ./...
go test -run '^$' -bench . -benchmem ./...
GOOS=js GOARCH=wasm go build ./...
go vet ./...
golangci-lint run
```

The GitHub Actions workflow (`.github/workflows/ci.yml`) runs `go vet`, the
race-enabled test suite with coverage, the js/wasm build and benchmarks. When
those checks pass on `master`/`main` (or on manual dispatch), it automatically
creates the next SemVer release, using the SemVer tag as the release name and
a body containing the changelog since the previous tag plus the benchmark
results.

External module dependencies are `golang.org/x/crypto` for cryptographic
primitives and `github.com/malivvan/binco` for the rpc integration.

## License

MIT — see [LICENSE](LICENSE).
