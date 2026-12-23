// Package tunnel implements minimal, self-contained, bidirectional multiplexed
// network tunnels over WebSocket connections.
//
// A tunnel is a single WebSocket connection that carries:
//
//   - a post-quantum hybrid handshake: X25519 combined with ML-KEM-768;
//   - an authenticated encrypted transport using XChaCha20-Poly1305;
//   - a stream multiplexer implementing a flow-controlled wire protocol.
//
// The client side establishes the WebSocket with browser-mimicking TLS
// fingerprints: TLS ClientHello profiles and browser WebSocket header order.
// The server side upgrades raw net.Conns with the in-tree WebSocket
// implementation without importing net/http.
//
// The package is self-contained: the WebSocket, TLS, browser-profile and crypto
// components live under internal/, and tunnel payloads are optionally
// compressed with the internal block codec.
//
// # Arbitrary connections
//
// Besides Dial (which performs the WebSocket upgrade), tunnels can be built
// directly over any transport from io.ReadWriteCloser to net.Conn:
// NetConn adapts a plain io.ReadWriteCloser to net.Conn (delegating available
// deadline/address methods and emulating what is missing), NewClient and
// NewServerConn create raw client/server tunnels over such a connection,
// DialConn performs the WebSocket client handshake over one, and
// (*Server).ServeConn accepts one on the server side.
//
// On platforms with Unix domain socket support, ListenAndServeUnix (or
// ListenAndServe with a "unix://" address) serves tunnels over a Unix socket,
// and WithUnixSocket or DialUnix makes Dial and DialRPC connect through one.
// Both ws:// and wss:// URLs work over a Unix socket; platforms without Unix
// socket support return ErrUnsupported.
//
// Heartbeats are always enabled with a minimum 10s interval so broken
// connections and remote closure are detected promptly.
//
// # Streams
//
// Both ends of a tunnel can be the stream initiator and the stream acceptor.
// The streams are ordinary net.Conn values, so the tunnel composes directly
// with github.com/malivvan/binco/rpc: a *Server or *Tunnel implements
// net.Listener, and *Tunnel.Dialer returns an rpc.DialerFunc that opens a new
// multiplexed stream for each connection.
//
// # js/wasm
//
// On GOOS=js GOARCH=wasm the Dial API (*Tunnel, methods, options and the binco
// rpc integration) is identical to native platforms. The host browser's native
// WebSocket is used as the transport, supplying its genuine browser TLS
// fingerprint and handshake headers; the hybrid handshake, encryption and
// multiplexing run unchanged inside WebAssembly. DialConn and server APIs are
// present with the same signatures but return ErrUnsupported because a browser
// cannot adopt arbitrary connections or accept incoming ones.
package tunnel
