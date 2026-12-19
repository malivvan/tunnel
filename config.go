package tunnel

import (
	"errors"
	"math"
	"time"
)

// Default configuration values. The multiplexer implements flow-controlled
// streams with keep-alives.
const (
	// MinKeepAliveInterval is the minimum heartbeat interval. Keep-alives
	// cannot be tuned below 10s so a dead peer is detected promptly.
	MinKeepAliveInterval = 10 * time.Second

	DefaultMaxFrameSize      = 32768
	DefaultMaxReceiveBuffer  = 4 << 20
	DefaultMaxStreamBuffer   = 64 << 10
	DefaultKeepAliveInterval = 10 * time.Second
	DefaultKeepAliveTimeout  = 20 * time.Second
	DefaultMaxMessageSize    = 64 << 10
	DefaultHandshakeTimeout  = 15 * time.Second
)

// Config contains the settings of a tunnel session and its multiplexer.
type Config struct {
	// KeepAliveDisabled is deprecated and ignored: heartbeats are always
	// enabled so that remote closure and broken connections are detected.
	KeepAliveDisabled bool

	// KeepAliveInterval is the interval between NOP keep-alive frames. Values
	// below MinKeepAliveInterval (10s) are raised to MinKeepAliveInterval.
	KeepAliveInterval time.Duration

	// KeepAliveTimeout is the maximum time without received frames before the
	// tunnel is closed.
	KeepAliveTimeout time.Duration

	// MaxFrameSize is the maximum payload size of a multiplexer frame. It must be
	// positive and at most 65535.
	MaxFrameSize int

	// MaxReceiveBuffer bounds the total data buffered across all streams of a
	// tunnel.
	MaxReceiveBuffer int

	// MaxStreamBuffer is the per-stream receive window advertised in
	// flow-control updates.
	MaxStreamBuffer int

	// MaxMessageSize is the maximum plaintext size carried by one encrypted
	// WebSocket message. Larger writes are split into several messages.
	MaxMessageSize int

	// HandshakeTimeout bounds the post-WebSocket hybrid handshake.
	HandshakeTimeout time.Duration
}

// DefaultConfig returns a Config populated with the default settings.
func DefaultConfig() *Config {
	return &Config{
		KeepAliveInterval: DefaultKeepAliveInterval,
		KeepAliveTimeout:  DefaultKeepAliveTimeout,
		MaxFrameSize:      DefaultMaxFrameSize,
		MaxReceiveBuffer:  DefaultMaxReceiveBuffer,
		MaxStreamBuffer:   DefaultMaxStreamBuffer,
		MaxMessageSize:    DefaultMaxMessageSize,
		HandshakeTimeout:  DefaultHandshakeTimeout,
	}
}

// normalized returns a copy of c with zero values filled in from
// DefaultConfig and validates the result.
func (c *Config) normalized() (*Config, error) {
	def := DefaultConfig()
	out := *def
	if c != nil {
		out = *c
	}
	if out.KeepAliveInterval <= 0 {
		out.KeepAliveInterval = def.KeepAliveInterval
	}
	if out.KeepAliveInterval < MinKeepAliveInterval {
		out.KeepAliveInterval = MinKeepAliveInterval
	}
	if out.KeepAliveTimeout <= 0 {
		out.KeepAliveTimeout = def.KeepAliveTimeout
	}
	if out.MaxFrameSize == 0 {
		out.MaxFrameSize = def.MaxFrameSize
	}
	if out.MaxReceiveBuffer == 0 {
		out.MaxReceiveBuffer = def.MaxReceiveBuffer
	}
	if out.MaxStreamBuffer == 0 {
		out.MaxStreamBuffer = def.MaxStreamBuffer
	}
	if out.MaxMessageSize == 0 {
		out.MaxMessageSize = def.MaxMessageSize
	}
	if out.HandshakeTimeout == 0 {
		out.HandshakeTimeout = def.HandshakeTimeout
	}
	if err := out.validate(); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Config) validate() error {
	if c.KeepAliveInterval < MinKeepAliveInterval {
		return errors.New("tunnel: keep-alive interval must be at least 10s")
	}
	if c.KeepAliveTimeout < c.KeepAliveInterval {
		return errors.New("tunnel: keep-alive timeout must not be smaller than keep-alive interval")
	}
	if c.MaxFrameSize <= 0 {
		return errors.New("tunnel: max frame size must be positive")
	}
	if c.MaxFrameSize > 65535 {
		return errors.New("tunnel: max frame size must not be larger than 65535")
	}
	if c.MaxReceiveBuffer <= 0 {
		return errors.New("tunnel: max receive buffer must be positive")
	}
	if c.MaxReceiveBuffer > math.MaxInt32 {
		return errors.New("tunnel: max receive buffer cannot be larger than 2147483647")
	}
	if c.MaxStreamBuffer <= 0 {
		return errors.New("tunnel: max stream buffer must be positive")
	}
	if c.MaxStreamBuffer > c.MaxReceiveBuffer {
		return errors.New("tunnel: max stream buffer must not be larger than max receive buffer")
	}
	if c.MaxMessageSize <= 0 {
		return errors.New("tunnel: max message size must be positive")
	}
	// Each encrypted message carries a one-byte payload flag and the AEAD tag
	// in addition to the plaintext, so the wire size must account for both.
	// Compare by subtraction to avoid integer overflow for absurdly large
	// values.
	if c.MaxMessageSize > maxRawPacketSize-1-aeadOverhead {
		return errors.New("tunnel: max message size is too large")
	}
	if c.HandshakeTimeout <= 0 {
		return errors.New("tunnel: handshake timeout must be positive")
	}
	return nil
}
