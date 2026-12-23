//go:build unix

package tunnel

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestUnixSocketPermissionErrors(t *testing.T) {
	requireUnixSockets(t)
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory permission checks")
	}
	dir, err := os.MkdirTemp("", "tun")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = os.Chmod(dir, 0o755)
		_ = os.RemoveAll(dir)
	}()

	stale := filepath.Join(dir, "stale.sock")
	ln, err := net.Listen("unix", stale)
	if err != nil {
		t.Fatal(err)
	}
	if ul, ok := ln.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	_ = ln.Close()
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	if _, err := listenUnixSocket(stale); err == nil {
		t.Fatal("expected stale socket removal permission error")
	}
	if _, err := listenUnixSocket(filepath.Join(dir, "fresh.sock")); err == nil {
		t.Fatal("expected listen permission error")
	}
}
