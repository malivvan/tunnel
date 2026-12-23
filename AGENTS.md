# AGENTS.md — tunnel

Guidance for coding agents working in this repository. Read this before
changing code, and keep the README in sync with user-visible behavior.

## Project

`github.com/malivvan/tunnel` is a self-contained Go package implementing
minimal, bidirectional, multiplexed and encrypted network tunnels over
WebSocket connections. Its client side mimics browser TLS fingerprints, its
server side upgrades raw connections without importing `net/http`, and its
public client API works identically on native platforms and `GOOS=js
GOARCH=wasm`.

Core components:

- post-quantum hybrid handshake: X25519 + ML-KEM-768, HKDF-SHA256, optional PSK;
- XChaCha20-Poly1305 packet encryption with per-direction sequence nonces;
- internal block compression for packet payloads (`internal/compress`);
- a stream multiplexer with flow control (`mux.go`);
- internal WebSocket, TLS/fingerprint and browser-profile packages under
  `internal/`; cryptographic primitives from `golang.org/x/crypto`;
- optional `binco/rpc` integration (`rpc.go`).

## Layout

- Root package files are the public API (`doc.go`, `options.go`, `dial.go`,
  `dial_conn.go`, `server.go`, `tunnel.go`, `raw.go`, `netconn.go`,
  `mux.go`, `conn.go`, `handshake.go`, `cipher.go`, `deadline.go`,
  `rpc.go`, `tls_helpers.go`, `socket_unix.go`, `socket_unsupported.go`).
- Root `*_test.go` files cover the public and internal behavior.
- `internal/compress`: block encoder/decoder and format helpers. Keep its
  implementation independent of external modules.
- `internal/profiles`: browser ClientHello and header-order profiles.
- `internal/tls`: TLS client/server implementation with browser ClientHello
  profiles.
- `internal/ws`: native and js/wasm WebSocket implementations.
- `.github/workflows/ci.yml`: test, benchmark, wasm build and release workflow.

## Build, test and verification

Use the narrowest check that proves the change, and run the full set before
finishing a multi-file change:

```sh
gofmt -l .
go vet ./...
golangci-lint run
go test -race -count=1 ./...
go test -cover ./...
go test -run '^$' -bench . -benchmem ./...
GOOS=js GOARCH=wasm go build ./...
```

For platform-sensitive changes (build tags, assembly, crypto fallbacks,
platform files), cross-compile representative targets:

```sh
GOOS=linux GOARCH=s390x go build ./...
GOOS=linux GOARCH=arm64 go build ./...
GOOS=darwin GOARCH=amd64 go build ./...
GOOS=windows GOARCH=amd64 go build ./...
GOOS=plan9 GOARCH=amd64 go build ./...
GOOS=js GOARCH=wasm go build ./...
```

Use `$TMPDIR` (or `/tmp`) for scratch scripts, probes and generated output;
never leave them in the repository.

## Conventions and invariants

- **Dependencies**: Go 1.27.3+. External modules are `github.com/malivvan/binco`
  (rpc integration) and `golang.org/x/crypto` (cryptographic primitives),
  pinned to published versions. Do not add `replace` directives or other
  module dependencies; implementation code belongs under `internal/`.
- **Self-contained implementation**: keep WebSocket, TLS, profile and
  compression code under `internal/`; use `golang.org/x/crypto` for
  cryptographic primitives, and describe the stream multiplexer and
  compression codec generically. Do not reference other libraries or
  implementations in code, comments or documentation.
- **Server must not import `net/http`**: verify with
  `grep -rn '"net/http"' --include='*.go' .` before finishing server changes.
- **API compatibility**: keep the public client API identical across native
  platforms and js/wasm. `DialConn` and server entry points exist on js/wasm
  and return `ErrUnsupported`.
- **Browser mimicry**: `Dial` resolves `WithProfile` and the WebSocket header
  order on every platform. On native platforms TLS ClientHello profiles are
  applied over the provided `TLSConfig`; on js/wasm the host browser supplies
  its native WebSocket, TLS fingerprint and headers.
- **Unix domain sockets**: `socket_unix.go` builds on `unix || windows` and
  implements `WithUnixSocket`, `DialUnix`, `ListenAndServeUnix` and the
  `unix://` address form in `ListenAndServe`. `socket_unsupported.go` returns
  errors wrapping `ErrUnsupported` elsewhere. Only remove stale paths that are
  sockets, reject existing non-socket files, and keep the socket removed on
  server close. Tests live in `unix_socket_test.go` and
  `unix_socket_unix_test.go`.
- **Error style**: exported failures use the `tunnel: ` prefix; keep sentinel
  errors wrapped with `fmt.Errorf("%w: ...", err)` so tests can use
  `errors.Is`.
- **Config**: `Config.normalized` fills zero values from `DefaultConfig` and
  validates bounds. Heartbeats are always enabled; `KeepAliveInterval` cannot
  go below `MinKeepAliveInterval` (10s).
- **Framing**: compressed packet plaintext starts with a one-byte flag
  (`0` raw, `1` compressed) followed by the payload. Keep checksum/tag
  overhead out of bounds and compare sizes without integer overflow
  (`MaxMessageSize > maxRawPacketSize-1-aeadOverhead`).
- **Multiplexer**: frames are `version(1B) | cmd(1B) | length(uint16 LE) | streamID(uint32 LE)`,
  with commands `SYN`, `FIN`, `PSH`, `NOP`, `UPD`. Flow control uses
  per-stream windows and a session receive-buffer bound. Preserve half-close
  and non-blocking close behavior.
- **Platform fallbacks**: crypto packages must build without assembly on
  unsupported architectures (for example, generic ChaCha20/Poly1305 on
  s390x). Add build tags or generic implementations rather than excluding
  platforms.
- **Security**: validate handshake lengths and versions, enforce frame and
  message limits, authenticate before decrypting payloads, and keep origin
  verification enabled by default. Never log keys or PSKs.
- **Tests**: prefer table-driven unit tests and deterministic synchronization
  channels over sleeps. Run the race detector for concurrency changes. Keep
  root package statement coverage high (currently ~98%).

## Release flow

CI runs vet, race tests with coverage, the js/wasm build and benchmarks. A
successful push to `master`/`main` (or manual workflow dispatch) computes the
next SemVer tag and creates a GitHub release with the changelog and benchmark
output. Keep `go.mod`/`go.sum` free of local replacement directives before
merging release changes.
