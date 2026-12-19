//go:build !js

package ws

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"net/url"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/malivvan/tunnel/internal/ws/errd"
)

// Header is a minimal case-insensitive HTTP header map.
type Header map[string][]string

func (h Header) Get(key string) string {
	vs := h[textproto.CanonicalMIMEHeaderKey(key)]
	if len(vs) == 0 {
		return ""
	}
	return vs[0]
}

func (h Header) Values(key string) []string {
	return h[textproto.CanonicalMIMEHeaderKey(key)]
}

func (h Header) Set(key, value string) {
	h[textproto.CanonicalMIMEHeaderKey(key)] = []string{value}
}

func (h Header) Add(key, value string) {
	k := textproto.CanonicalMIMEHeaderKey(key)
	h[k] = append(h[k], value)
}

func (h Header) Clone() Header {
	out := make(Header, len(h))
	for k, vs := range h {
		out[k] = append([]string(nil), vs...)
	}
	return out
}

// Response is the minimal WebSocket handshake response.
type Response struct {
	StatusCode int
	Header     Header
}

// DialOptions represents Dial's options.
type DialOptions struct {
	// HTTPHeader specifies the HTTP headers included in the handshake request.
	HTTPHeader Header
	// Host optionally overrides the Host header.
	Host string
	// Subprotocols lists the WebSocket subprotocols to negotiate.
	Subprotocols []string
	// HeaderOrder specifies the order in which HTTP headers appear in the
	// handshake request.
	HeaderOrder []string
	// NetDialContext dials the underlying connection.
	NetDialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	// NetDialTLSContext dials a secure connection for wss/https URLs.
	NetDialTLSContext func(ctx context.Context, network, addr string) (net.Conn, error)
}

// AcceptOptions represents Serve's options.
type AcceptOptions struct {
	Subprotocols       []string
	InsecureSkipVerify bool
	OriginPatterns     []string
}

// Dial performs a WebSocket handshake on url.
func Dial(ctx context.Context, rawURL string, opts *DialOptions) (*Conn, *Response, error) {
	if opts == nil {
		opts = &DialOptions{}
	}
	conn, resp, err := dialHandshake(ctx, rawURL, opts)
	if err != nil {
		return nil, resp, err
	}
	return conn, resp, nil
}

func dialHandshake(ctx context.Context, rawURL string, opts *DialOptions) (_ *Conn, _ *Response, err error) {
	defer errd.Wrap(&err, "failed to WebSocket dial")

	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to parse url: %w", err)
	}
	switch u.Scheme {
	case "ws":
		u.Scheme = "http"
	case "wss":
		u.Scheme = "https"
	case "http", "https":
	default:
		return nil, nil, fmt.Errorf("unexpected url scheme: %q", u.Scheme)
	}

	addr := u.Host
	if _, _, err := net.SplitHostPort(addr); err != nil {
		if u.Scheme == "https" {
			addr = net.JoinHostPort(addr, "443")
		} else {
			addr = net.JoinHostPort(addr, "80")
		}
	}
	conn, err := dialHandshakeConn(ctx, u, addr, opts.NetDialContext, opts.NetDialTLSContext)
	if err != nil {
		return nil, nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	keyBytes := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, keyBytes); err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("failed to generate Sec-WebSocket-Key: %w", err)
	}
	secKey := base64.StdEncoding.EncodeToString(keyBytes)
	secAccept := secWebSocketAccept(secKey)

	header := opts.HTTPHeader.Clone()
	if header == nil {
		header = Header{}
	}
	header.Set("Connection", "Upgrade")
	header.Set("Upgrade", "websocket")
	header.Set("Sec-WebSocket-Version", "13")
	header.Set("Sec-WebSocket-Key", secKey)
	if len(opts.Subprotocols) > 0 {
		header.Set("Sec-WebSocket-Protocol", strings.Join(opts.Subprotocols, ","))
	}

	bw := bufio.NewWriter(conn)
	host := opts.Host
	if host == "" {
		host = u.Host
		if h := header.Get("Host"); h != "" {
			host = h
		}
	}
	reqURI := u.RequestURI()
	if reqURI == "" {
		reqURI = "/"
	}
	_, _ = fmt.Fprintf(bw, "GET %s HTTP/1.1\r\n", reqURI)
	hostName := "Host"
	for _, k := range opts.HeaderOrder {
		if textproto.CanonicalMIMEHeaderKey(k) == "Host" {
			hostName = k
			break
		}
	}
	_, _ = fmt.Fprintf(bw, "%s: %s\r\n", hostName, host)
	written := make(map[string]bool, len(header))
	for _, k := range opts.HeaderOrder {
		ck := textproto.CanonicalMIMEHeaderKey(k)
		if ck == "Host" || written[ck] {
			continue
		}
		vs, ok := header[ck]
		if !ok {
			continue
		}
		for _, v := range vs {
			_, _ = fmt.Fprintf(bw, "%s: %s\r\n", k, v)
		}
		written[ck] = true
	}
	rest := make([]string, 0, len(header))
	for k := range header {
		if k == "Host" || written[k] {
			continue
		}
		rest = append(rest, k)
	}
	sort.Strings(rest)
	for _, k := range rest {
		for _, v := range header[k] {
			_, _ = fmt.Fprintf(bw, "%s: %s\r\n", k, v)
		}
	}
	_, _ = fmt.Fprintf(bw, "\r\n")
	if err := bw.Flush(); err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("failed to write handshake request: %w", err)
	}

	br := bufio.NewReader(conn)
	resp, err := readHTTPResponse(br)
	if err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("failed to read handshake response: %w", err)
	}
	_ = conn.SetDeadline(time.Time{})
	if err := verifyServerResponse(opts, secAccept, resp); err != nil {
		_ = conn.Close()
		return nil, resp, err
	}

	c := newConn(connConfig{
		subprotocol: resp.Header.Get("Sec-WebSocket-Protocol"),
		rwc:         conn,
		client:      true,
		br:          br,
		bw:          bw,
	})
	return c, resp, nil
}

func dialHandshakeConn(ctx context.Context, u *url.URL, addr string, netDial, netDialTLS func(context.Context, string, string) (net.Conn, error)) (net.Conn, error) {
	if u.Scheme == "https" && netDialTLS != nil {
		conn, err := netDialTLS(ctx, "tcp", addr)
		if err != nil {
			return nil, fmt.Errorf("failed to dial WebSocket server: %w", err)
		}
		return conn, nil
	}
	if netDial != nil {
		conn, err := netDial(ctx, "tcp", addr)
		if err != nil {
			return nil, fmt.Errorf("failed to dial WebSocket server: %w", err)
		}
		return conn, nil
	}
	if u.Scheme == "https" {
		d := tls.Dialer{NetDialer: new(net.Dialer), Config: &tls.Config{ServerName: u.Hostname()}}
		conn, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, fmt.Errorf("failed to dial WebSocket server: %w", err)
		}
		return conn, nil
	}
	conn, err := new(net.Dialer).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("failed to dial WebSocket server: %w", err)
	}
	return conn, nil
}

func verifyServerResponse(opts *DialOptions, secAccept string, resp *Response) error {
	if resp.StatusCode != 101 {
		return fmt.Errorf("expected handshake response status code 101 but got %d", resp.StatusCode)
	}
	if !headerContainsTokenIgnoreCase(resp.Header, "Connection", "Upgrade") {
		return fmt.Errorf("WebSocket protocol violation: Connection header %q does not contain Upgrade", resp.Header.Get("Connection"))
	}
	if !headerContainsTokenIgnoreCase(resp.Header, "Upgrade", "websocket") {
		return fmt.Errorf("WebSocket protocol violation: Upgrade header %q does not contain websocket", resp.Header.Get("Upgrade"))
	}
	if resp.Header.Get("Sec-WebSocket-Accept") != secAccept {
		return fmt.Errorf("WebSocket protocol violation: invalid Sec-WebSocket-Accept %q", resp.Header.Get("Sec-WebSocket-Accept"))
	}
	if len(opts.Subprotocols) > 0 {
		if err := verifySubprotocol(opts.Subprotocols, resp); err != nil {
			return err
		}
	}
	return nil
}

func verifySubprotocol(subprotos []string, resp *Response) error {
	proto := resp.Header.Get("Sec-WebSocket-Protocol")
	if proto == "" {
		return nil
	}
	for _, sp := range subprotos {
		if strings.EqualFold(sp, proto) {
			return nil
		}
	}
	return fmt.Errorf("WebSocket protocol violation: unexpected Sec-WebSocket-Protocol from server: %q", proto)
}

// Serve performs a WebSocket handshake on a raw net.Conn.
func Serve(conn net.Conn, opts *AcceptOptions) (*Conn, error) {
	if opts == nil {
		opts = &AcceptOptions{}
	}
	br := bufio.NewReader(conn)
	req, err := readHTTPRequest(br)
	if err != nil {
		writeHTTPError(conn, 400, err.Error())
		_ = conn.Close()
		return nil, err
	}
	code, err := verifyClientRequest(req)
	if err != nil {
		writeHTTPError(conn, code, err.Error())
		_ = conn.Close()
		return nil, err
	}
	if !opts.InsecureSkipVerify {
		if err := authenticateOrigin(req, opts.OriginPatterns); err != nil {
			writeHTTPError(conn, 403, err.Error())
			_ = conn.Close()
			return nil, err
		}
	}
	subproto := selectSubprotocol(req, opts.Subprotocols)
	bw := bufio.NewWriter(conn)
	_, _ = fmt.Fprintf(bw, "HTTP/1.1 101 Switching Protocols\r\n")
	_, _ = fmt.Fprintf(bw, "Upgrade: websocket\r\n")
	_, _ = fmt.Fprintf(bw, "Connection: Upgrade\r\n")
	_, _ = fmt.Fprintf(bw, "Sec-WebSocket-Accept: %s\r\n", secWebSocketAccept(req.Header.Get("Sec-WebSocket-Key")))
	if subproto != "" {
		_, _ = fmt.Fprintf(bw, "Sec-WebSocket-Protocol: %s\r\n", subproto)
	}
	_, _ = fmt.Fprintf(bw, "\r\n")
	if err := bw.Flush(); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("failed to write handshake response: %w", err)
	}
	c := newConn(connConfig{
		subprotocol: subproto,
		rwc:         conn,
		client:      false,
		br:          br,
		bw:          bw,
	})
	return c, nil
}

type httpRequest struct {
	Method     string
	RequestURI string
	Proto      string
	Host       string
	Header     Header
}

func readHTTPRequest(br *bufio.Reader) (*httpRequest, error) {
	line, err := readLine(br)
	if err != nil {
		return nil, err
	}
	parts := strings.SplitN(line, " ", 3)
	if len(parts) != 3 {
		return nil, errors.New("malformed HTTP request line")
	}
	req := &httpRequest{Method: parts[0], RequestURI: parts[1], Proto: parts[2], Header: Header{}}
	if err := readHeaders(br, req.Header); err != nil {
		return nil, err
	}
	req.Host = req.Header.Get("Host")
	return req, nil
}

func readHTTPResponse(br *bufio.Reader) (*Response, error) {
	line, err := readLine(br)
	if err != nil {
		return nil, err
	}
	parts := strings.SplitN(line, " ", 3)
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "HTTP/") {
		return nil, errors.New("malformed HTTP response line")
	}
	var code int
	if _, err := fmt.Sscanf(parts[1], "%d", &code); err != nil {
		return nil, errors.New("malformed HTTP status code")
	}
	resp := &Response{StatusCode: code, Header: Header{}}
	if err := readHeaders(br, resp.Header); err != nil {
		return nil, err
	}
	return resp, nil
}

func readLine(br *bufio.Reader) (string, error) {
	line, err := br.ReadString('\n')
	if err != nil {
		return "", err
	}
	line = strings.TrimSuffix(line, "\n")
	line = strings.TrimSuffix(line, "\r")
	return line, nil
}

func readHeaders(br *bufio.Reader, h Header) error {
	for {
		line, err := readLine(br)
		if err != nil {
			return err
		}
		if line == "" {
			return nil
		}
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			return errors.New("malformed HTTP header")
		}
		h.Add(strings.TrimSpace(key), strings.TrimSpace(val))
	}
}

func verifyClientRequest(r *httpRequest) (int, error) {
	if r.Proto != "HTTP/1.1" && r.Proto != "HTTP/1.0" {
		return 426, fmt.Errorf("WebSocket protocol violation: handshake request must be at least HTTP/1.1: %q", r.Proto)
	}
	if r.Proto == "HTTP/1.0" {
		return 426, fmt.Errorf("WebSocket protocol violation: handshake request must be at least HTTP/1.1: %q", r.Proto)
	}
	if !headerContainsTokenIgnoreCase(r.Header, "Connection", "Upgrade") {
		return 426, fmt.Errorf("WebSocket protocol violation: Connection header %q does not contain Upgrade", r.Header.Get("Connection"))
	}
	if !headerContainsTokenIgnoreCase(r.Header, "Upgrade", "websocket") {
		return 426, fmt.Errorf("WebSocket protocol violation: Upgrade header %q does not contain websocket", r.Header.Get("Upgrade"))
	}
	if r.Method != "GET" {
		return 405, fmt.Errorf("WebSocket protocol violation: handshake request method is not GET but %q", r.Method)
	}
	if r.Header.Get("Sec-WebSocket-Version") != "13" {
		return 400, fmt.Errorf("unsupported WebSocket protocol version (only 13 is supported): %q", r.Header.Get("Sec-WebSocket-Version"))
	}
	keys := r.Header.Values("Sec-WebSocket-Key")
	if len(keys) == 0 {
		return 400, errors.New("WebSocket protocol violation: missing Sec-WebSocket-Key")
	}
	if len(keys) > 1 {
		return 400, errors.New("WebSocket protocol violation: multiple Sec-WebSocket-Key headers")
	}
	key := strings.TrimSpace(keys[0])
	if v, err := base64.StdEncoding.DecodeString(key); err != nil || len(v) != 16 {
		return 400, fmt.Errorf("WebSocket protocol violation: invalid Sec-WebSocket-Key %q", key)
	}
	return 0, nil
}

func authenticateOrigin(r *httpRequest, originHosts []string) error {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return nil
	}
	u, err := url.Parse(origin)
	if err != nil {
		return fmt.Errorf("failed to parse Origin header %q: %w", origin, err)
	}
	if strings.EqualFold(r.Host, u.Host) {
		return nil
	}
	for _, hostPattern := range originHosts {
		target := u.Host
		if strings.Contains(hostPattern, "://") {
			target = u.Scheme + "://" + u.Host
		}
		matched, err := path.Match(strings.ToLower(hostPattern), strings.ToLower(target))
		if err != nil {
			return fmt.Errorf("failed to parse path pattern %q: %w", hostPattern, err)
		}
		if matched {
			return nil
		}
	}
	if u.Host == "" {
		return fmt.Errorf("request Origin %q is not a valid URL with a host", origin)
	}
	return fmt.Errorf("request Origin %q is not authorized for Host %q", u.Host, r.Host)
}

func selectSubprotocol(r *httpRequest, subprotocols []string) string {
	cps := headerTokens(r.Header, "Sec-WebSocket-Protocol")
	for _, sp := range subprotocols {
		for _, cp := range cps {
			if strings.EqualFold(sp, cp) {
				return cp
			}
		}
	}
	return ""
}

func headerContainsTokenIgnoreCase(h Header, key, token string) bool {
	for _, t := range headerTokens(h, key) {
		if strings.EqualFold(t, token) {
			return true
		}
	}
	return false
}

func headerTokens(h Header, key string) []string {
	key = textproto.CanonicalMIMEHeaderKey(key)
	var tokens []string
	for _, v := range h[key] {
		v = strings.TrimSpace(v)
		for _, t := range strings.Split(v, ",") {
			tokens = append(tokens, strings.TrimSpace(t))
		}
	}
	return tokens
}

var keyGUID = []byte("258EAFA5-E914-47DA-95CA-C5AB0DC85B11")

func secWebSocketAccept(secWebSocketKey string) string {
	h := sha1.New()
	h.Write([]byte(secWebSocketKey))
	h.Write(keyGUID)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func writeHTTPError(conn net.Conn, code int, msg string) {
	status := map[int]string{
		400: "Bad Request",
		403: "Forbidden",
		405: "Method Not Allowed",
		426: "Upgrade Required",
	}[code]
	if status == "" {
		status = "Bad Request"
	}
	body := msg + "\n"
	bw := bufio.NewWriter(conn)
	_, _ = fmt.Fprintf(bw, "HTTP/1.1 %d %s\r\n", code, status)
	_, _ = fmt.Fprintf(bw, "Content-Type: text/plain; charset=utf-8\r\n")
	_, _ = fmt.Fprintf(bw, "Content-Length: %d\r\n", len(body))
	_, _ = fmt.Fprintf(bw, "Connection: close\r\n\r\n")
	_, _ = bw.WriteString(body)
	_ = bw.Flush()
}
