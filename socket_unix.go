//go:build unix || windows

package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
)

// checkUnixSocketSupport reports whether Unix domain sockets are available on
// the current platform.
func checkUnixSocketSupport() error {
	return nil
}

// dialUnixSocket connects to the Unix domain socket at path.
func dialUnixSocket(ctx context.Context, path string) (net.Conn, error) {
	var dialer net.Dialer
	return dialer.DialContext(ctx, "unix", path)
}

// listenUnixSocket creates a Unix domain socket listener at path. A stale
// socket left at path by a previous process is removed; any other existing
// file is rejected so the caller never overwrites unrelated data.
func listenUnixSocket(path string) (net.Listener, error) {
	if path == "" {
		return nil, errors.New("tunnel: unix socket path is required")
	}
	info, err := os.Lstat(path)
	switch {
	case err == nil:
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("tunnel: unix socket path %q exists and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("tunnel: remove stale unix socket %q: %w", path, err)
		}
	case errors.Is(err, os.ErrNotExist):
		// Fresh socket path.
	default:
		return nil, fmt.Errorf("tunnel: inspect unix socket path %q: %w", path, err)
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("tunnel: listen on unix socket %q: %w", path, err)
	}
	return ln, nil
}
