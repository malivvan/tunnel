//go:build js

package websocket

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"strings"
	"sync"
	"sync/atomic"
	"syscall/js"

	"github.com/malivvan/tunnel/internal/websocket/wsjs"
)

type opcode int

const (
	opContinuation opcode = iota
	opText
	opBinary
	_
	_
	_
	_
	_
	opClose
	opPing
	opPong
)

// MessageType represents the type of a WebSocket message.
type MessageType int

const (
	MessageText MessageType = iota + 1
	MessageBinary
)

// StatusCode represents a WebSocket status code.
type StatusCode int

const (
	StatusNormalClosure           StatusCode = 1000
	StatusGoingAway               StatusCode = 1001
	StatusProtocolError           StatusCode = 1002
	StatusUnsupportedData         StatusCode = 1003
	statusReserved                StatusCode = 1004
	StatusNoStatusRcvd            StatusCode = 1005
	StatusAbnormalClosure         StatusCode = 1006
	StatusInvalidFramePayloadData StatusCode = 1007
	StatusPolicyViolation         StatusCode = 1008
	StatusMessageTooBig           StatusCode = 1009
	StatusMandatoryExtension      StatusCode = 1010
	StatusInternalError           StatusCode = 1011
	StatusServiceRestart          StatusCode = 1012
	StatusTryAgainLater           StatusCode = 1013
	StatusBadGateway              StatusCode = 1014
	StatusTLSHandshake            StatusCode = 1015
)

type CloseError struct {
	Code   StatusCode
	Reason string
}

func (ce CloseError) Error() string {
	return fmt.Sprintf("status = %v and reason = %q", ce.Code, ce.Reason)
}

func CloseStatus(err error) StatusCode {
	var ce CloseError
	if errors.As(err, &ce) {
		return ce.Code
	}
	return -1
}

// Header is a minimal HTTP header map (accepted for API compatibility; the
// browser controls WebSocket handshake headers).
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

// DialOptions represents Dial's options. On WASM only Subprotocols is used.
type DialOptions struct {
	HTTPHeader        Header
	Host              string
	Subprotocols      []string
	HeaderOrder       []string
	NetDialContext    func(ctx context.Context, network, addr string) (net.Conn, error)
	NetDialTLSContext func(ctx context.Context, network, addr string) (net.Conn, error)
}

// AcceptOptions is unused on WASM.
type AcceptOptions struct {
	Subprotocols       []string
	InsecureSkipVerify bool
	OriginPatterns     []string
}

// Conn provides a wrapper around the browser WebSocket API.
type Conn struct {
	noCopy noCopy
	ws     wsjs.WebSocket

	msgReadLimit atomic.Int64

	closeReadMu  sync.Mutex
	closeReadCtx context.Context

	closingMu     sync.Mutex
	closeOnce     sync.Once
	closed        chan struct{}
	closeErrOnce  sync.Once
	closeErr      error
	closeWasClean bool

	releaseOnClose   func()
	releaseOnError   func()
	releaseOnMessage func()

	readSignal chan struct{}
	readBufMu  sync.Mutex
	readBuf    []wsjs.MessageEvent
}

func (c *Conn) init() {
	c.closed = make(chan struct{})
	c.readSignal = make(chan struct{}, 1)
	c.msgReadLimit.Store(32768)
	c.releaseOnClose = c.ws.OnClose(func(e wsjs.CloseEvent) {
		err := CloseError{Code: StatusCode(e.Code), Reason: e.Reason}
		c.close(err, e.WasClean)
		c.releaseOnClose()
		c.releaseOnError()
		c.releaseOnMessage()
	})
	c.releaseOnError = c.ws.OnError(func(v js.Value) {
		c.setCloseErr(errors.New(v.Get("message").String()))
		c.closeWithInternal()
	})
	c.releaseOnMessage = c.ws.OnMessage(func(e wsjs.MessageEvent) {
		c.readBufMu.Lock()
		c.readBuf = append(c.readBuf, e)
		c.readBufMu.Unlock()
		select {
		case c.readSignal <- struct{}{}:
		default:
		}
	})
}

func (c *Conn) close(err error, wasClean bool) {
	c.closeOnce.Do(func() {
		if !wasClean {
			err = fmt.Errorf("unclean connection close: %w", err)
		}
		c.setCloseErr(err)
		c.closeWasClean = wasClean
		close(c.closed)
	})
}

func (c *Conn) closeWithInternal() {
	_ = c.Close(StatusInternalError, "something went wrong")
}

func (c *Conn) Read(ctx context.Context) (MessageType, []byte, error) {
	c.closeReadMu.Lock()
	closedRead := c.closeReadCtx != nil
	c.closeReadMu.Unlock()
	if closedRead {
		return 0, nil, errors.New("WebSocket connection read closed")
	}
	select {
	case <-ctx.Done():
		_ = c.Close(StatusPolicyViolation, "read timed out")
		return 0, nil, ctx.Err()
	case <-c.readSignal:
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
	c.readBufMu.Lock()
	me := c.readBuf[0]
	copy(c.readBuf, c.readBuf[1:])
	c.readBuf = c.readBuf[:len(c.readBuf)-1]
	hasMore := len(c.readBuf) > 0
	c.readBufMu.Unlock()
	if hasMore {
		select {
		case c.readSignal <- struct{}{}:
		default:
		}
	}
	switch data := me.Data.(type) {
	case string:
		return MessageText, []byte(data), nil
	case []byte:
		return MessageBinary, data, nil
	default:
		return 0, nil, errors.New("unexpected message data type")
	}
}

func (c *Conn) Reader(ctx context.Context) (MessageType, io.Reader, error) {
	typ, p, err := c.Read(ctx)
	if err != nil {
		return 0, nil, err
	}
	return typ, bytes.NewReader(p), nil
}

func (c *Conn) Write(ctx context.Context, typ MessageType, p []byte) error {
	if c.isClosed() {
		return net.ErrClosed
	}
	var err error
	switch typ {
	case MessageBinary:
		err = c.ws.SendBytes(p)
	case MessageText:
		err = c.ws.SendText(string(p))
	default:
		err = fmt.Errorf("unexpected message type: %v", typ)
	}
	if err != nil {
		c.setCloseErr(err)
		c.closeWithInternal()
		return err
	}
	return nil
}

func (c *Conn) Close(code StatusCode, reason string) error {
	c.closingMu.Lock()
	defer c.closingMu.Unlock()
	if c.isClosed() {
		return net.ErrClosed
	}
	err := c.ws.Close(int(code), reason)
	if err != nil {
		return err
	}
	<-c.closed
	if !c.closeWasClean {
		return c.closeErr
	}
	return nil
}

func (c *Conn) CloseNow() error {
	return c.Close(StatusGoingAway, "")
}

func (c *Conn) SetReadLimit(n int64) {
	c.msgReadLimit.Store(n)
}

func (c *Conn) Subprotocol() string {
	return c.ws.Subprotocol()
}

func (c *Conn) setCloseErr(err error) {
	c.closeErrOnce.Do(func() {
		c.closeErr = fmt.Errorf("WebSocket closed: %w", err)
	})
}

func (c *Conn) isClosed() bool {
	select {
	case <-c.closed:
		return true
	default:
		return false
	}
}

// Dial creates a new browser WebSocket connection.
func Dial(ctx context.Context, rawURL string, opts *DialOptions) (*Conn, *Response, error) {
	if opts == nil {
		opts = &DialOptions{}
	}
	url := strings.Replace(rawURL, "http://", "ws://", 1)
	url = strings.Replace(url, "https://", "wss://", 1)
	ws, err := wsjs.New(url, opts.Subprotocols)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to WebSocket dial %q: %w", rawURL, err)
	}
	c := &Conn{ws: ws}
	c.init()
	openCh := make(chan struct{})
	releaseOpen := ws.OnOpen(func(js.Value) { close(openCh) })
	defer releaseOpen()
	select {
	case <-ctx.Done():
		_ = c.Close(StatusPolicyViolation, "dial timed out")
		return nil, nil, ctx.Err()
	case <-openCh:
		return c, &Response{StatusCode: 101}, nil
	case <-c.closed:
		return nil, nil, net.ErrClosed
	}
}

// Serve is unsupported on WASM.
func Serve(conn net.Conn, opts *AcceptOptions) (*Conn, error) {
	return nil, errors.New("unimplemented")
}

type mu struct {
	c  *Conn
	ch chan struct{}
}

func newMu(c *Conn) *mu  { return &mu{c: c, ch: make(chan struct{}, 1)} }
func (m *mu) forceLock() { m.ch <- struct{}{} }
func (m *mu) tryLock() bool {
	select {
	case m.ch <- struct{}{}:
		return true
	default:
		return false
	}
}
func (m *mu) unlock() {
	select {
	case <-m.ch:
	default:
	}
}

type noCopy struct{}

func (*noCopy) Lock() {}
