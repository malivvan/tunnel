// The multiplexer in this file implements a stripped, self-contained version 2
// multiplexing protocol.

package tunnel

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// multiplexer protocol version 2 frame layout:
//
//	+---------------+---------------+-------------------------------+
//	| VERSION (1B)  |    CMD (1B)   |          LENGTH (2B)          |
//	+---------------+---------------+-------------------------------+
//	|                          STREAMID (4B)                        |
//	+---------------------------------------------------------------+
//	|                        DATA (Variable)                        |
//	+---------------------------------------------------------------+
const (
	muxVersion = 2

	headerSize   = 8
	sizeOfVer    = 1
	sizeOfCmd    = 1
	sizeOfLength = 2
	sizeOfSid    = 4

	cmdSYN byte = iota // stream open
	cmdFIN             // stream close / EOF
	cmdPSH             // stream data
	cmdNOP             // keep-alive

	// cmdUPD reports bytes consumed and the receive window (protocol v2).
	cmdUPD
	szCmdUPD = 8

	// initialPeerWindow is the initial estimate of the peer's receive window
	// advertised by the version 2 multiplexing protocol.
	initialPeerWindow = 262144
)

var (
	errMuxProtocol = errors.New("tunnel: invalid multiplexer frame")
	errMuxGoAway   = errors.New("tunnel: stream id overflow")
	errMuxConsumed = errors.New("tunnel: peer consumed more than sent")
	errWouldBlock  = errors.New("tunnel: operation would block")
	errKeepAlive   = errors.New("tunnel: keep-alive timeout")
)

type timeoutError struct{}

func (timeoutError) Error() string   { return "tunnel: i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }
func (timeoutError) Unwrap() error   { return os.ErrDeadlineExceeded }

var errTimeout net.Error = timeoutError{}

// muxSession is the stripped version 2 multiplexer session: it owns the
// encrypted io.ReadWriteCloser, multiplexes streams and implements per-stream
// sliding window flow control. Traffic shaping, the slab allocator and protocol
// v1 are intentionally omitted.
type muxSession struct {
	conn     io.ReadWriteCloser
	cfg      *Config
	isClient bool

	// bucket bounds the total receive buffer across streams.
	bucket       atomic.Int64
	bucketNotify chan struct{}

	mu      sync.Mutex
	streams map[uint32]*muxStream
	nextID  uint32
	termErr error

	acceptCh chan *muxStream

	done         chan struct{}
	shutdownOnce sync.Once
	readDone     chan struct{}

	writeMu      sync.Mutex
	writeBuf     []byte
	recvScratch  []byte
	lastActivity atomic.Int64
	pingInFlight atomic.Bool
}

func newMuxSession(conn io.ReadWriteCloser, cfg *Config, isClient bool) *muxSession {
	s := &muxSession{
		conn:         conn,
		cfg:          cfg,
		isClient:     isClient,
		bucketNotify: make(chan struct{}, 1),
		streams:      make(map[uint32]*muxStream),
		acceptCh:     make(chan *muxStream, 1024),
		done:         make(chan struct{}),
		readDone:     make(chan struct{}),
	}
	s.bucket.Store(int64(cfg.MaxReceiveBuffer))
	s.lastActivity.Store(time.Now().UnixNano())
	if isClient {
		s.nextID = 1
	}
	go s.recvLoop()
	go s.timerLoop()
	return s
}

func (s *muxSession) err() error {
	s.mu.Lock()
	err := s.termErr
	s.mu.Unlock()
	if err != nil {
		return err
	}
	select {
	case <-s.done:
		return io.ErrClosedPipe
	default:
		return nil
	}
}

func (s *muxSession) isClosed() bool {
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}

func (s *muxSession) shutdown(err error, closeConn bool) {
	if err == nil {
		err = io.ErrClosedPipe
	}
	s.shutdownOnce.Do(func() {
		s.mu.Lock()
		s.termErr = err
		streams := make([]*muxStream, 0, len(s.streams))
		for _, st := range s.streams {
			streams = append(streams, st)
		}
		s.streams = make(map[uint32]*muxStream)
		s.mu.Unlock()

		close(s.done)
		for _, st := range streams {
			st.sessionClose()
		}
		if closeConn {
			_ = s.conn.Close()
		}
	})
}

// Close closes the session and all of its streams.
func (s *muxSession) Close() error {
	s.shutdown(io.ErrClosedPipe, true)
	return nil
}

func (s *muxSession) notifyBucket() {
	select {
	case s.bucketNotify <- struct{}{}:
	default:
	}
}

func (s *muxSession) returnTokens(n int) {
	if n <= 0 {
		return
	}
	if s.bucket.Add(int64(n)) > 0 {
		s.notifyBucket()
	}
}

func (s *muxSession) getStream(sid uint32) *muxStream {
	s.mu.Lock()
	st := s.streams[sid]
	s.mu.Unlock()
	return st
}

func (s *muxSession) allocStreamID() (uint32, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Detect wraparound before advancing.
	if s.nextID+2 < s.nextID {
		return 0, errMuxGoAway
	}
	s.nextID += 2
	return s.nextID, nil
}

// OpenStream opens a new stream on the session.
func (s *muxSession) OpenStream() (*muxStream, error) {
	if err := s.err(); err != nil {
		return nil, err
	}
	sid, err := s.allocStreamID()
	if err != nil {
		return nil, err
	}
	st := newMuxStream(sid, s)

	s.mu.Lock()
	if s.termErr != nil {
		err = s.termErr
		s.mu.Unlock()
		return nil, err
	}
	s.streams[sid] = st
	s.mu.Unlock()

	if err := s.writeFrame(cmdSYN, sid, nil); err != nil {
		s.streamClosed(sid)
		st.sessionClose()
		return nil, err
	}
	return st, nil
}

// AcceptStream waits for and returns the next peer-initiated stream.
func (s *muxSession) AcceptStream() (*muxStream, error) {
	select {
	case st := <-s.acceptCh:
		if err := s.err(); err != nil {
			st.sessionClose()
			return nil, err
		}
		return st, nil
	case <-s.done:
		return nil, s.err()
	}
}

// streamClosed removes a stream from the session and reclaims its unread
// receive buffer tokens.
func (s *muxSession) streamClosed(sid uint32) {
	s.mu.Lock()
	st, ok := s.streams[sid]
	if ok {
		delete(s.streams, sid)
	}
	s.mu.Unlock()
	if !ok {
		return
	}
	if n := st.discardBuffered(); n > 0 {
		s.returnTokens(n)
	}
}

func (s *muxSession) writeFrame(cmd byte, sid uint32, data []byte) error {
	if len(data) > 65535 {
		return fmt.Errorf("%w: frame payload too large", errMuxProtocol)
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.err(); err != nil {
		return err
	}
	need := headerSize + len(data)
	if cap(s.writeBuf) < need {
		s.writeBuf = make([]byte, need)
	} else {
		s.writeBuf = s.writeBuf[:need]
	}
	buf := s.writeBuf
	buf[0] = muxVersion
	buf[1] = cmd
	binary.LittleEndian.PutUint16(buf[2:4], uint16(len(data)))
	binary.LittleEndian.PutUint32(buf[4:8], sid)
	copy(buf[headerSize:], data)

	n, err := s.conn.Write(buf)
	if err == nil && n != len(buf) {
		err = io.ErrShortWrite
	}
	if err != nil {
		s.shutdown(err, true)
		return err
	}
	return nil
}

// readBuffer returns a reusable slice of at least n bytes for the receive
// loop. readRecord is only ever called from recvLoop, and pushBytes copies the
// data into the stream buffer before returning, so the slice can safely be
// reused across frames without a per-frame allocation.
func (s *muxSession) readBuffer(n int) []byte {
	if cap(s.recvScratch) < n {
		s.recvScratch = make([]byte, n)
	}
	return s.recvScratch[:n]
}

func (s *muxSession) readRecord() error {
	var hdr [headerSize]byte
	if _, err := io.ReadFull(s.conn, hdr[:]); err != nil {
		return err
	}
	s.lastActivity.Store(time.Now().UnixNano())

	if hdr[0] != muxVersion {
		return fmt.Errorf("%w: version %d", errMuxProtocol, hdr[0])
	}
	cmd := hdr[1]
	length := int(binary.LittleEndian.Uint16(hdr[2:4]))
	sid := binary.LittleEndian.Uint32(hdr[4:8])

	switch cmd {
	case cmdNOP:
		if length != 0 {
			return errMuxProtocol
		}
		return nil

	case cmdSYN:
		if length != 0 {
			return errMuxProtocol
		}
		if s.isClosed() {
			return io.ErrClosedPipe
		}
		s.mu.Lock()
		if _, exists := s.streams[sid]; exists {
			s.mu.Unlock()
			return nil
		}
		st := newMuxStream(sid, s)
		s.streams[sid] = st
		s.mu.Unlock()
		select {
		case s.acceptCh <- st:
		case <-s.done:
			s.streamClosed(sid)
			st.sessionClose()
			return io.ErrClosedPipe
		}
		return nil

	case cmdFIN:
		if length != 0 {
			return errMuxProtocol
		}
		if st := s.getStream(sid); st != nil {
			st.fin()
		}
		return nil

	case cmdPSH:
		if length == 0 {
			return nil
		}
		data := s.readBuffer(length)
		if _, err := io.ReadFull(s.conn, data); err != nil {
			return err
		}
		st := s.getStream(sid)
		if st == nil {
			return nil
		}
		if n := st.pushBytes(data); n > 0 {
			s.bucket.Add(-int64(n))
		}
		return nil

	case cmdUPD:
		if length != szCmdUPD {
			return errMuxProtocol
		}
		var payload [szCmdUPD]byte
		if _, err := io.ReadFull(s.conn, payload[:]); err != nil {
			return err
		}
		if st := s.getStream(sid); st != nil {
			consumed := binary.LittleEndian.Uint32(payload[0:4])
			window := binary.LittleEndian.Uint32(payload[4:8])
			if window > math.MaxInt32 {
				return errMuxProtocol
			}
			st.update(consumed, window)
		}
		return nil

	default:
		return fmt.Errorf("%w: command %d", errMuxProtocol, cmd)
	}
}

func (s *muxSession) recvLoop() {
	defer close(s.readDone)
	var err error

loop:
	for {
		if s.isClosed() {
			err = s.err()
			break
		}
		for s.bucket.Load() <= 0 {
			select {
			case <-s.done:
				err = s.err()
				break loop
			case <-s.bucketNotify:
				if s.isClosed() {
					err = s.err()
					break loop
				}
			}
		}
		err = s.readRecord()
		if err != nil {
			if s.isClosed() {
				err = s.err()
			}
			break
		}
	}
	s.shutdown(err, true)
}

func (s *muxSession) timerLoop() {
	// Keep-alives are always enabled: interval is at least 10s (enforced by
	// Config.normalized), so a dead peer is detected within KeepAliveTimeout.
	ping := time.NewTicker(s.cfg.KeepAliveInterval)
	defer ping.Stop()
	// KeepAliveTimeout is always at least MinKeepAliveInterval (10s), so a 1s
	// check granularity detects a dead peer well within the timeout window.
	checkInterval := time.Second
	check := time.NewTicker(checkInterval)
	defer check.Stop()

	for {
		select {
		case <-s.done:
			return
		case <-ping.C:
			// Never let a stalled write block timeout detection.
			if s.pingInFlight.CompareAndSwap(false, true) {
				go func() {
					defer s.pingInFlight.Store(false)
					if err := s.writeFrame(cmdNOP, 0, nil); err == nil {
						s.notifyBucket()
					}
				}()
			}
		case now := <-check.C:
			last := s.lastActivity.Load()
			if now.Sub(time.Unix(0, last)) >= s.cfg.KeepAliveTimeout {
				s.shutdown(errKeepAlive, true)
				return
			}
		}
	}
}

// muxStream is a bidirectional stream multiplexed over a muxSession. It
// implements net.Conn.
type muxStream struct {
	id   uint32
	sess *muxSession

	frameSize             int
	windowUpdateThreshold uint32

	mu          sync.Mutex
	recvBuf     bytes.Buffer
	readClosed  bool // peer sent FIN
	writeClosed bool // local CloseWrite/Close
	closed      bool
	numRead     uint32
	incr        uint32

	writeMu      sync.Mutex
	numWritten   uint32
	peerConsumed atomic.Uint32
	peerWindow   atomic.Uint32

	forcedClose atomic.Bool
	done        chan struct{}
	doneOnce    sync.Once

	chReaderWakeup chan struct{}
	chWriterWakeup chan struct{}
	chUpdate       chan struct{}

	readDeadline  *deadlineTimer
	writeDeadline *deadlineTimer
}

func newMuxStream(id uint32, sess *muxSession) *muxStream {
	st := &muxStream{
		id:             id,
		sess:           sess,
		frameSize:      sess.cfg.MaxFrameSize,
		chReaderWakeup: make(chan struct{}, 1),
		chWriterWakeup: make(chan struct{}, 1),
		chUpdate:       make(chan struct{}, 1),
		done:           make(chan struct{}),
		readDeadline:   newDeadlineTimer(),
		writeDeadline:  newDeadlineTimer(),
	}
	st.peerWindow.Store(initialPeerWindow)
	st.windowUpdateThreshold = uint32(sess.cfg.MaxStreamBuffer / 2)
	return st
}

// ID returns the multiplexer stream identifier.
func (st *muxStream) ID() uint32 { return st.id }

func (st *muxStream) closeDone() {
	st.doneOnce.Do(func() {
		close(st.done)
	})
}

func (st *muxStream) wakeReader() {
	select {
	case st.chReaderWakeup <- struct{}{}:
	default:
	}
}

func (st *muxStream) wakeWriter() {
	select {
	case st.chWriterWakeup <- struct{}{}:
	default:
	}
}

func (st *muxStream) update(consumed, window uint32) {
	st.peerConsumed.Store(consumed)
	st.peerWindow.Store(window)
	select {
	case st.chUpdate <- struct{}{}:
	default:
	}
}

func (st *muxStream) pushBytes(data []byte) int {
	st.mu.Lock()
	if st.readClosed || st.closed || st.forcedClose.Load() {
		st.mu.Unlock()
		return 0
	}
	n, _ := st.recvBuf.Write(data)
	st.mu.Unlock()
	if n > 0 {
		st.wakeReader()
	}
	return n
}

func (st *muxStream) discardBuffered() int {
	st.mu.Lock()
	n := st.recvBuf.Len()
	st.recvBuf.Reset()
	st.mu.Unlock()
	return n
}

func (st *muxStream) fin() {
	st.mu.Lock()
	if st.readClosed {
		st.mu.Unlock()
		return
	}
	st.readClosed = true
	st.mu.Unlock()
	st.wakeReader()
	st.tryHalfCloseCleanup()
}

func (st *muxStream) tryHalfCloseCleanup() {
	st.mu.Lock()
	if st.closed || !st.readClosed || !st.writeClosed || st.recvBuf.Len() > 0 {
		st.mu.Unlock()
		return
	}
	st.closed = true
	st.mu.Unlock()
	st.clearDeadlines()
	st.closeDone()
	st.sess.streamClosed(st.id)
}

func (st *muxStream) clearDeadlines() {
	st.readDeadline.Set(time.Time{})
	st.writeDeadline.Set(time.Time{})
}

func (st *muxStream) sessionClose() {
	st.forcedClose.Store(true)
	st.clearDeadlines()
	st.closeDone()
	st.mu.Lock()
	st.recvBuf.Reset()
	st.closed = true
	st.mu.Unlock()
	st.wakeReader()
	st.wakeWriter()
}

func (st *muxStream) tryRead(b []byte) (n int, consumed uint32, err error) {
	if st.forcedClose.Load() {
		return 0, 0, io.ErrClosedPipe
	}
	if err := st.readDeadline.Err(); err != nil {
		return 0, 0, err
	}

	st.mu.Lock()
	if st.forcedClose.Load() {
		st.mu.Unlock()
		return 0, 0, io.ErrClosedPipe
	}
	if st.recvBuf.Len() > 0 {
		n, _ = st.recvBuf.Read(b)
		st.numRead += uint32(n)
		st.incr += uint32(n)
		if st.incr >= st.windowUpdateThreshold || st.numRead == uint32(n) {
			consumed = st.numRead
			st.incr = 0
		}
		st.mu.Unlock()
		st.sess.returnTokens(n)
		return n, consumed, nil
	}
	readClosed := st.readClosed
	closed := st.closed
	st.mu.Unlock()
	if readClosed || closed {
		return 0, 0, io.EOF
	}
	return 0, 0, errWouldBlock
}

func (st *muxStream) waitRead() error {
	select {
	case <-st.chReaderWakeup:
		return nil
	case <-st.done:
		if st.forcedClose.Load() {
			return io.ErrClosedPipe
		}
		return nil
	case <-st.sess.done:
		if st.forcedClose.Load() {
			return io.ErrClosedPipe
		}
		return st.sess.err()
	case <-st.readDeadline.Done():
		if st.forcedClose.Load() {
			return io.ErrClosedPipe
		}
		if err := st.readDeadline.Err(); err != nil {
			return err
		}
		return nil
	}
}

func (st *muxStream) sendWindowUpdate(consumed uint32) error {
	var payload [szCmdUPD]byte
	binary.LittleEndian.PutUint32(payload[0:4], consumed)
	binary.LittleEndian.PutUint32(payload[4:8], uint32(st.sess.cfg.MaxStreamBuffer))
	return st.sess.writeFrame(cmdUPD, st.id, payload[:])
}

// Read implements net.Conn.
func (st *muxStream) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	for {
		n, consumed, err := st.tryRead(b)
		if err == errWouldBlock {
			if werr := st.waitRead(); werr != nil {
				return 0, werr
			}
			continue
		}
		if err != nil {
			return n, err
		}
		if consumed > 0 {
			if uerr := st.sendWindowUpdate(consumed); uerr != nil {
				st.tryHalfCloseCleanup()
				return n, uerr
			}
		}
		st.tryHalfCloseCleanup()
		return n, nil
	}
}

func (st *muxStream) checkWrite() error {
	if st.forcedClose.Load() {
		return io.ErrClosedPipe
	}
	st.mu.Lock()
	writeClosed := st.writeClosed
	closed := st.closed
	st.mu.Unlock()
	if writeClosed || closed {
		return io.ErrClosedPipe
	}
	if err := st.sess.err(); err != nil {
		return err
	}
	if err := st.writeDeadline.Err(); err != nil {
		return err
	}
	return nil
}

// Write implements net.Conn.
func (st *muxStream) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	st.writeMu.Lock()
	defer st.writeMu.Unlock()

	sent := 0
	for len(b) > 0 {
		if err := st.checkWrite(); err != nil {
			return sent, err
		}
		inflight := int32(st.numWritten - st.peerConsumed.Load())
		if inflight < 0 {
			return sent, errMuxConsumed
		}
		win := int32(st.peerWindow.Load()) - inflight
		if win > 0 {
			n := len(b)
			if n > int(win) {
				n = int(win)
			}
			for n > 0 {
				size := n
				if size > st.frameSize {
					size = st.frameSize
				}
				if err := st.sess.writeFrame(cmdPSH, st.id, b[:size]); err != nil {
					return sent, err
				}
				st.numWritten += uint32(size)
				sent += size
				b = b[size:]
				n -= size
			}
			continue
		}

		select {
		case <-st.done:
		case <-st.chWriterWakeup:
		case <-st.chUpdate:
		case <-st.writeDeadline.Done():
		case <-st.sess.done:
		}

		if err := st.checkWrite(); err != nil {
			return sent, err
		}
	}
	return sent, nil
}

// sendFIN sends FIN in the background so closing a stream can never block on
// an in-flight write or on a stalled transport.
func (st *muxStream) sendFIN() {
	go func() {
		st.writeMu.Lock()
		_ = st.sess.writeFrame(cmdFIN, st.id, nil)
		st.writeMu.Unlock()
	}()
}

// CloseWrite half-closes the stream, sending FIN to the peer.
func (st *muxStream) CloseWrite() error {
	st.mu.Lock()
	if st.writeClosed || st.closed || st.forcedClose.Load() {
		st.mu.Unlock()
		return io.ErrClosedPipe
	}
	st.writeClosed = true
	st.mu.Unlock()
	st.wakeWriter()
	st.sendFIN()
	st.tryHalfCloseCleanup()
	return nil
}

// Close implements net.Conn.
func (st *muxStream) Close() error {
	st.forcedClose.Store(true)
	st.clearDeadlines()
	st.closeDone()

	st.mu.Lock()
	alreadyWriteClosed := st.writeClosed
	st.writeClosed = true
	st.closed = true
	st.mu.Unlock()
	st.wakeReader()
	st.wakeWriter()

	if !alreadyWriteClosed {
		st.sendFIN()
	}
	st.sess.streamClosed(st.id)
	return nil
}

func (st *muxStream) LocalAddr() net.Addr {
	if c, ok := st.sess.conn.(interface{ LocalAddr() net.Addr }); ok {
		if addr := c.LocalAddr(); addr != nil {
			return addr
		}
	}
	return tunnelAddr{network: "tunnel", address: "local"}
}

func (st *muxStream) RemoteAddr() net.Addr {
	if c, ok := st.sess.conn.(interface{ RemoteAddr() net.Addr }); ok {
		if addr := c.RemoteAddr(); addr != nil {
			return addr
		}
	}
	return tunnelAddr{network: "tunnel", address: "remote"}
}

func (st *muxStream) SetDeadline(t time.Time) error {
	st.readDeadline.Set(t)
	st.wakeReader()
	st.writeDeadline.Set(t)
	st.wakeWriter()
	return nil
}

func (st *muxStream) SetReadDeadline(t time.Time) error {
	st.readDeadline.Set(t)
	st.wakeReader()
	return nil
}

func (st *muxStream) SetWriteDeadline(t time.Time) error {
	st.writeDeadline.Set(t)
	st.wakeWriter()
	return nil
}
