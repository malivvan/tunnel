package tunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// maxRawPacketSize bounds a single framed packet on a raw io.ReadWriteCloser
// transport before allocating.
const maxRawPacketSize = 64 << 20

var errNilConn = errors.New("tunnel: nil connection")

// packetConn is the internal message transport used by the hybrid handshake
// and the encrypted tunnel layer. WebSocket connections implement it with
// binary WebSocket messages; raw io.ReadWriteCloser connections implement it
// with a 4-byte big-endian length prefix.
type packetConn interface {
	ReadPacket(ctx context.Context) ([]byte, error)
	WritePacket(ctx context.Context, p []byte) error
	Close() error
}

// rawPacketConn frames packets over a byte stream connection.
type rawPacketConn struct {
	conn    net.Conn
	readMu  sync.Mutex
	writeMu sync.Mutex
	wbuf    []byte
}

func newRawPacketConn(conn net.Conn) *rawPacketConn {
	return &rawPacketConn{conn: conn}
}

func (c *rawPacketConn) ReadPacket(context.Context) ([]byte, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	var hdr [4]byte
	if _, err := io.ReadFull(c.conn, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > maxRawPacketSize {
		return nil, errors.New("tunnel: raw packet too large")
	}
	if n == 0 {
		return []byte{}, nil
	}
	data := make([]byte, int(n))
	if _, err := io.ReadFull(c.conn, data); err != nil {
		return nil, err
	}
	return data, nil
}

func (c *rawPacketConn) WritePacket(_ context.Context, p []byte) error {
	if len(p) > maxRawPacketSize {
		return errors.New("tunnel: raw packet too large")
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	need := 4 + len(p)
	if cap(c.wbuf) < need {
		c.wbuf = make([]byte, need)
	} else {
		c.wbuf = c.wbuf[:need]
	}
	buf := c.wbuf
	binary.BigEndian.PutUint32(buf[:4], uint32(len(p)))
	copy(buf[4:], p)
	for len(buf) > 0 {
		n, err := c.conn.Write(buf)
		if n > 0 {
			buf = buf[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func (c *rawPacketConn) Close() error {
	return c.conn.Close()
}

// newRawTunnel builds a client- or server-role tunnel over an already
// established connection. The connection may be anything from an
// io.ReadWriteCloser to a net.Conn; missing net.Conn methods are supplied by
// NetConn.
func newRawTunnel(conn io.ReadWriteCloser, cfg *Config, psk []byte, isClient bool) (*Tunnel, error) {
	if conn == nil {
		return nil, errNilConn
	}
	nc := NetConn(conn)
	pc := newRawPacketConn(nc)

	if cfg.HandshakeTimeout > 0 {
		_ = nc.SetDeadline(time.Now().Add(cfg.HandshakeTimeout))
	}
	var (
		readKey, writeKey [32]byte
		err               error
	)
	if isClient {
		readKey, writeKey, err = clientHandshake(context.Background(), pc, psk)
	} else {
		readKey, writeKey, err = serverHandshake(context.Background(), pc, psk)
	}
	if cfg.HandshakeTimeout > 0 {
		_ = nc.SetDeadline(time.Time{})
	}
	if err != nil {
		_ = nc.Close()
		return nil, err
	}
	sc := newSecureConn(pc, readKey, writeKey, cfg.MaxMessageSize,
		nonNilAddr(nc.LocalAddr(), "local"), nonNilAddr(nc.RemoteAddr(), "remote"))
	sess := newMuxSession(sc, cfg, isClient)
	return &Tunnel{sess: sess, conn: sc}, nil
}
