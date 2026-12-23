//go:build !unix && !windows

package tunnel

import (
	"context"
	"fmt"
	"net"
)

func checkUnixSocketSupport() error {
	return fmt.Errorf("%w: unix sockets", ErrUnsupported)
}

func dialUnixSocket(context.Context, string) (net.Conn, error) {
	return nil, checkUnixSocketSupport()
}

func listenUnixSocket(string) (net.Listener, error) {
	return nil, checkUnixSocketSupport()
}
