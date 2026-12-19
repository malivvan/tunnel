# tunnel

[![Go Reference](https://pkg.go.dev/badge/github.com/malivvan/tunnel.svg)](https://pkg.go.dev/github.com/malivvan/tunnel)
![Go](https://img.shields.io/badge/go-1.27.3%2B-00ADD8?logo=go)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Server](https://img.shields.io/badge/server-no%20net%2Fhttp-success)

`github.com/malivvan/tunnel` implements minimal, self-contained, bidirectional
multiplexed network tunnels over WebSocket connections whose client side mimics
browser TLS fingerprints.

Each tunnel is a single connection carrying:

- a post-quantum hybrid handshake: **X25519 + ML-KEM-768**;
- an authenticated encrypted transport using **XChaCha20-Poly1305**;
- a stripped port of [`xtaci/smux`](https://github.com/xtaci/smux) speaking
  **smux protocol v2** (flow-controlled streams);
- always-on heartbeats with a **10s minimum interval** to detect broken peers
  and remote closure promptly.

There is no gRPC support. Every multiplexed stream is a `net.Conn`, so
[`github.com/malivvan/binco`](https://github.com/malivvan/binco)'s `rpc`
package runs directly over a tunnel.

## Contents

- [Features](#features)
- [Installation](#installation)
- [Quick start](#quick-start)
- [binco rpc](#binco-rpc)
- [Arbitrary `io.ReadWriteCloser` transports](#arbitrary-ioreadwritecloser-transports)
- [js/wasm](#jswasm)
- [Protocol and security](#protocol-and-security)
- [API overview](#api-overview)
- [Demo](#demo)
- [Testing](#testing)
- [License](#license)

## Features

- **Browser-mimicking WebSocket client** on desktop builds:
  `github.com/malivvan/client/profiles` selects a uTLS ClientHello from
  `github.com/malivvan/tls`, and the upgrade request uses the browser's
  WebSocket header order, extension advertisement and permessage-deflate
  selection via `github.com/malivvan/http/websocket`.
- **WebSocket server without `net/http`**: `(*Server).ServeConn` upgrades raw
  connections with `github.com/malivvan/http/websocket.Serve`, on top of raw
  TCP or a `github.com/malivvan/tls` listener.
- **Hybrid key exchange**: ephemeral X25519 plus ML-KEM-768 (FIPS 203),
  combined with HKDF-SHA256 over the handshake transcript and optional PSK
  mixing.
- **XChaCha20-Poly1305** per direction with monotonic message-sequence nonces
  and in-place decryption / reusable write buffers.
- **Stripped smux v2 multiplexer**: `SYN`, `FIN`, `PSH`, `NOP`, `UPD` frames,
  per-stream sliding-window flow control, session receive-buffer bound and
  half-close support. Traffic shaping, the slab allocator and protocol v1 are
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
- **js/wasm**: same client API on `GOOS=js GOARCH=wasm` using the browser's
  native WebSocket; server methods return `ErrUnsupported`.

## Installation

```sh
go get github.com/malivvan/tunnel
```

## Quick start

### Server

```go
package main

import (
	"io"
	"log"
	"net"

	"github.com/malivvan/tls"
	"github.com/malivvan/tunnel"
)

func main() {
	psk := []byte("change-me")

	srv := tunnel.NewServer(
		tunnel.WithServerConfig(tunnel.DefaultConfig()),
		tunnel.WithServerPSK(psk),
	)

	// Serve WebSocket tunnels over TLS without net/http.
	rawLn, err := net.Listen("tcp", ":443")
	if err != nil {
		log.Fatal(err)
	}
	ln := tls.NewListener(rawLn, mustTLSConfig())
	go func() {
		if err := srv.Serve(ln); err != nil {
			log.Println(err)
		}
	}()

	// Accepted streams are ordinary net.Conns.
	for {
		conn, err := srv.Accept()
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

`Server.ServeConn(conn)` also accepts anything from `io.ReadWriteCloser` to
`net.Conn`; `Server.ListenAndServe(addr, tlsConfig)` is available for simple
setups.

### Client

```go
tun, err := tunnel.Dial(ctx, "wss://example.com/tunnel",
	tunnel.WithProfile("chrome_150"),
	tunnel.WithPSK([]byte("change-me")),
)
if err != nil {
	log.Fatal(err)
}
defer tun.Close()

stream, err := tun.Open() // net.Conn; both sides can Open and Accept
if err != nil {
	log.Fatal(err)
}
defer stream.Close()

_, _ = stream.Write([]byte("hello"))
```

Additional options: `WithConfig`, `WithInsecureSkipVerify`, `WithTLSConfig`,
`WithHeader`, `WithHandshakeTimeout`. An empty or unknown profile name falls
back to the default Chrome profile.

## binco rpc

`*Server` implements `net.Listener` for streams accepted from all tunnels, and
`*Tunnel` implements `net.Listener` for streams of a single tunnel.
`(*Tunnel).Dialer()` opens a new multiplexed stream for each rpc connection.

```go
// Server
rpcServer := rpc.NewServer()
rpcServer.Handler.Handle("Echo", func(ctx *rpc.Request) {
	var v string
	if err := ctx.Bind(&v); err != nil {
		ctx.Error(err)
		return
	}
	ctx.Write("echo: " + v)
})

go rpcServer.Serve(tunnelServer) // tunnelServer is a *tunnel.Server
```

```go
// Client
client, tun, err := tunnel.DialRPC(ctx, "wss://example.com/tunnel", nil,
	tunnel.WithProfile("chrome_150"),
)
if err != nil {
	log.Fatal(err)
}
defer tun.Close()
defer client.Stop()

var rsp string
err = client.Call("Echo", "hello", &rsp, 5*time.Second)
```

`Server.ServeRPC(rpcServer)` and `Tunnel.ServeRPC(rpcServer)` are shorthands
for `rpcServer.Serve(listener)`.

## Arbitrary `io.ReadWriteCloser` transports

```go
// Adapt a plain RWC to net.Conn: available deadline/address methods are
// delegated, missing ones are emulated (deadline expiry closes the transport
// to interrupt blocked I/O) and addresses always fall back to non-nil values.
nc := tunnel.NetConn(rwc)

// Raw encrypted tunnel directly over any RWC or net.Conn (no WebSocket).
client, err := tunnel.NewClient(rwc, tunnel.WithConfig(cfg), tunnel.WithPSK(psk))
server, err := tunnel.NewServerConn(rwc,
	tunnel.WithServerConfig(cfg), tunnel.WithServerPSK(psk))

// Or perform the WebSocket client handshake over an existing connection.
// wss/https URLs are wrapped with the selected uTLS fingerprint.
client, err = tunnel.DialConn(ctx, rwcOrNetConn, "wss://example.com/tunnel",
	tunnel.WithProfile("chrome_150"))

// Server-side WebSocket upgrade over an RWC, or a raw tunnel using the
// server's configuration.
srv.ServeConn(rwcOrNetConn)
server, err = srv.NewTunnel(rwc)
```

## js/wasm

On `GOOS=js GOARCH=wasm` the browser owns the WebSocket transport and TLS
fingerprint. The public client API is identical to desktop:

```go
tun, err := tunnel.Dial(ctx, "wss://example.com/tunnel")
stream, err := tun.Open()
client, tun, err := tunnel.DialRPC(ctx, "wss://example.com/tunnel", nil)
```

The hybrid handshake, XChaCha20-Poly1305 encryption and smux v2 multiplexing
run unchanged in WebAssembly. `DialConn` and server methods exist with matching
signatures and return `ErrUnsupported` on js/wasm.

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
5. The decrypted stream carries smux v2 frames (8-byte header:
   `version|cmd|length(uint16 LE)|streamID(uint32 LE)`).

Security notes: the tunnel encryption is independent of transport TLS and can
be authenticated further with `WithPSK`/`WithServerPSK`. A mismatched PSK
causes packet authentication to fail on the first encrypted frame. The server
verifies WebSocket origins by default; use `WithOriginPatterns` or
`WithAllowAnyOrigin` to adjust that policy.

## API overview

| API | Purpose |
|-----|---------|
| `Dial(ctx, url, opts...)` | Dial a WebSocket tunnel (browser fingerprint on desktop, browser WebSocket on js/wasm). |
| `DialConn(ctx, rwc, url, opts...)` | WebSocket + tunnel handshake over an existing connection (desktop). |
| `NewClient(rwc, opts...)` | Raw client tunnel over any `io.ReadWriteCloser` / `net.Conn`. |
| `NewServerConn(rwc, opts...)` | Raw server tunnel over any `io.ReadWriteCloser` / `net.Conn`. |
| `NewServer(opts...)` | Create a `net.Listener`-compatible tunnel server. |
| `NetConn(rwc)` | Adapt an RWC to `net.Conn` with dynamic deadline/address support. |
| `Tunnel.Open()` / `Tunnel.Accept()` | Open or accept a multiplexed stream (`net.Conn`). |
| `Tunnel.Dialer()` / `DialRPC(...)` | Use a tunnel with `binco/rpc`. |
| `Server.Serve`, `ServeConn`, `ListenAndServe` | Accept raw connections and upgrade them to tunnels. |
| `Server.Accept` / `Tunnel.Accept` | `net.Listener.Accept` over tunnel streams. |

## Demo

```sh
go run ./demo
```

The demo starts a self-signed WSS echo server and a binco rpc server, connects
with a Chrome-mimicking client, echoes three multiplexed streams and calls an
rpc method over the tunnel.

## Testing

```sh
go test ./...
go test -race ./...
go test -cover ./...
GOOS=js GOARCH=wasm go build ./...
go vet ./...
```

Local development uses `replace` directives in `go.mod` pointing at sibling
checkouts of `client`, `crypto`, `http`, `tls` and `binco`.

## License

MIT — see [LICENSE](LICENSE). The smux v2 multiplexer in `smux.go` is a
stripped port of [`xtaci/smux`](https://github.com/xtaci/smux), Copyright (c)
2016-2017 xtaci, licensed under the MIT License.
