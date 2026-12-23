package tunnel

import (
	"math"
	"testing"
	"time"

	"github.com/malivvan/tunnel/internal/tls"
)

func TestConfigValidateBranches(t *testing.T) {
	base := DefaultConfig()
	cases := []struct {
		name    string
		mutate  func(*Config)
		wantErr bool
	}{
		{"valid", func(c *Config) {}, false},
		{"interval below min", func(c *Config) { c.KeepAliveInterval = time.Second }, true},
		{"timeout below interval", func(c *Config) { c.KeepAliveTimeout = 5 * time.Second }, true},
		{"frame size zero", func(c *Config) { c.MaxFrameSize = 0 }, true},
		{"frame size negative", func(c *Config) { c.MaxFrameSize = -1 }, true},
		{"frame size too large", func(c *Config) { c.MaxFrameSize = 65536 }, true},
		{"receive buffer zero", func(c *Config) { c.MaxReceiveBuffer = 0 }, true},
		{"receive buffer negative", func(c *Config) { c.MaxReceiveBuffer = -1 }, true},
		{"receive buffer too large", func(c *Config) { c.MaxReceiveBuffer = math.MaxInt32 + 1 }, true},
		{"stream buffer zero", func(c *Config) { c.MaxStreamBuffer = 0 }, true},
		{"stream buffer larger than receive", func(c *Config) { c.MaxStreamBuffer = c.MaxReceiveBuffer + 1 }, true},
		{"message size zero", func(c *Config) { c.MaxMessageSize = 0 }, true},
		{"message size negative", func(c *Config) { c.MaxMessageSize = -1 }, true},
		{"message size too large", func(c *Config) { c.MaxMessageSize = maxRawPacketSize + 1 }, true},
		{"message size boundary", func(c *Config) { c.MaxMessageSize = maxRawPacketSize - 1 - aeadOverhead }, false},
		{"message size overflow", func(c *Config) { c.MaxMessageSize = math.MaxInt }, true},
		{"handshake timeout zero", func(c *Config) { c.HandshakeTimeout = 0 }, true},
		{"handshake timeout negative", func(c *Config) { c.HandshakeTimeout = -time.Second }, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := *base
			tc.mutate(&c)
			err := c.validate()
			if tc.wantErr && err == nil {
				t.Fatal("expected validation error")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected validation error: %v", err)
			}
		})
	}
}

func TestConfigNormalized(t *testing.T) {
	if c, err := (*Config)(nil).normalized(); err != nil {
		t.Fatal(err)
	} else if c.KeepAliveInterval != DefaultKeepAliveInterval ||
		c.KeepAliveTimeout != DefaultKeepAliveTimeout ||
		c.MaxFrameSize != DefaultMaxFrameSize ||
		c.MaxReceiveBuffer != DefaultMaxReceiveBuffer ||
		c.MaxStreamBuffer != DefaultMaxStreamBuffer ||
		c.MaxMessageSize != DefaultMaxMessageSize ||
		c.HandshakeTimeout != DefaultHandshakeTimeout {
		t.Fatalf("nil config not defaulted: %+v", c)
	}

	if c, err := (&Config{}).normalized(); err != nil {
		t.Fatal(err)
	} else if c.MaxFrameSize != DefaultMaxFrameSize || c.HandshakeTimeout != DefaultHandshakeTimeout {
		t.Fatalf("zero config not defaulted: %+v", c)
	}

	c := DefaultConfig()
	c.KeepAliveInterval = time.Second
	c.KeepAliveTimeout = 0
	n, err := c.normalized()
	if err != nil {
		t.Fatal(err)
	}
	if n.KeepAliveInterval != MinKeepAliveInterval {
		t.Fatalf("interval = %v, want %v", n.KeepAliveInterval, MinKeepAliveInterval)
	}
	if n.KeepAliveTimeout != DefaultKeepAliveTimeout {
		t.Fatalf("timeout = %v, want %v", n.KeepAliveTimeout, DefaultKeepAliveTimeout)
	}

	bad := DefaultConfig()
	bad.KeepAliveTimeout = 5 * time.Second
	if _, err := bad.normalized(); err == nil {
		t.Fatal("expected normalized validation error")
	}
}

func TestDialOptions(t *testing.T) {
	psk := []byte("secret")
	cfg := DefaultConfig()
	cfg.MaxFrameSize = 4096
	tlsCfg := &tls.Config{ServerName: "example.com"}
	cfg2 := DefaultConfig()
	cfg2.MaxFrameSize = 1024
	var opts []DialOption
	opts = append(opts,
		nil,
		WithConfig(cfg),
		WithPSK(psk),
		WithProfile("chrome_133"),
		WithInsecureSkipVerify(),
		WithTLSConfig(tlsCfg),
		WithHeader("X-Test", "one"),
		WithHeader("X-Test", "two"),
		WithHeader("Other", "v"),
		WithUnixSocket("/tmp/tunnel.sock"),
	)
	// Mutating the source must not change the stored copy.
	psk[0] = 'X'

	d := newDialConfig(opts)
	if d.config != cfg || d.config.MaxFrameSize != 4096 {
		t.Fatal("WithConfig not applied")
	}
	if string(d.psk) != "secret" {
		t.Fatalf("WithPSK did not copy: %q", d.psk)
	}
	if d.profile != "chrome_133" || !d.insecureSkipVerify || d.tlsConfig != tlsCfg {
		t.Fatalf("dial options not applied: %+v", d)
	}
	if got := d.headers["X-Test"]; len(got) != 2 || got[0] != "one" || got[1] != "two" {
		t.Fatalf("headers = %#v", d.headers)
	}
	if got := d.headers["Other"]; len(got) != 1 || got[0] != "v" {
		t.Fatalf("headers = %#v", d.headers)
	}
	if d.unixSocket != "/tmp/tunnel.sock" || !d.unixSocketSet {
		t.Fatalf("unix socket option not applied: %q %v", d.unixSocket, d.unixSocketSet)
	}

	// WithHandshakeTimeout on a nil config creates a fresh config.
	d = newDialConfig([]DialOption{WithHandshakeTimeout(3 * time.Second)})
	if d.config == nil || d.config.HandshakeTimeout != 3*time.Second {
		t.Fatalf("timeout not applied: %+v", d.config)
	}

	// WithHandshakeTimeout on an existing config must not mutate the caller's.
	copyCfg := DefaultConfig()
	copyCfg.HandshakeTimeout = 7 * time.Second
	d = newDialConfig([]DialOption{WithConfig(copyCfg), WithHandshakeTimeout(2 * time.Second)})
	if d.config.HandshakeTimeout != 2*time.Second || copyCfg.HandshakeTimeout != 7*time.Second {
		t.Fatalf("config copy broken: got %v caller %v", d.config.HandshakeTimeout, copyCfg.HandshakeTimeout)
	}

	d = newDialConfig([]DialOption{WithConfig(cfg2)})
	if d.config.MaxFrameSize != 1024 {
		t.Fatal("WithConfig replacement failed")
	}
}

func TestServerOptions(t *testing.T) {
	cfg := DefaultConfig()
	psk := []byte("srv")
	patterns := []string{"example.com", "*.example.org"}
	handler := func(*Tunnel) {}
	opts := []ServerOption{
		nil,
		WithServerConfig(cfg),
		WithServerPSK(psk),
		WithOriginPatterns(patterns...),
		WithAllowAnyOrigin(),
		WithTunnelHandler(handler),
	}
	psk[0] = 'X'
	patterns[0] = "mutated"

	sc := newServerConfig(opts)
	if sc.config != cfg {
		t.Fatal("WithServerConfig not applied")
	}
	if string(sc.psk) != "srv" {
		t.Fatalf("WithServerPSK did not copy: %q", sc.psk)
	}
	if len(sc.originPatterns) != 2 || sc.originPatterns[0] != "example.com" {
		t.Fatalf("origin patterns = %#v", sc.originPatterns)
	}
	if !sc.insecureSkipVerify {
		t.Fatal("WithAllowAnyOrigin not applied")
	}
	if sc.tunnelHandler == nil {
		t.Fatal("WithTunnelHandler not applied")
	}
}
