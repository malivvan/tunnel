package tunnel

import (
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestTLSHelpers(t *testing.T) {
	cfg := testTLSConfig(t)
	cert := cfg.Certificates[0]
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	got, err := X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	if len(got.Certificate) == 0 {
		t.Fatal("X509KeyPair returned no certificates")
	}
	if _, err := X509KeyPair([]byte("invalid"), keyPEM); err == nil {
		t.Fatal("expected invalid certificate error")
	}

	dir := t.TempDir()
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatalf("LoadX509KeyPair: %v", err)
	}
	if len(loaded.Certificate) == 0 {
		t.Fatal("LoadX509KeyPair returned no certificates")
	}
	if _, err := LoadX509KeyPair(filepath.Join(dir, "missing.pem"), keyFile); err == nil {
		t.Fatal("expected missing certificate file error")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn := NewTLSListener(ln, cfg)
	if tlsLn == nil || tlsLn.Addr() == nil {
		t.Fatal("NewTLSListener returned an invalid listener")
	}
	if err := tlsLn.Close(); err != nil {
		t.Fatal(err)
	}

	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	tlsConn := NewTLSServerConn(client, cfg)
	if tlsConn == nil || tlsConn.LocalAddr() == nil {
		t.Fatal("NewTLSServerConn returned an invalid connection")
	}
	if err := tlsConn.Close(); err != nil {
		t.Fatal(err)
	}
	_ = server.Close()
}
