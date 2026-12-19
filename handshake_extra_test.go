package tunnel

import (
	"context"
	"crypto/mlkem"
	"encoding/binary"
	"errors"
	"testing"
)

func makeTestClientHello(t *testing.T, badVersion byte, zeroPub bool) []byte {
	t.Helper()
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	ek := dk.EncapsulationKey().Bytes()
	hello := make([]byte, clientHelloSize)
	hello[0] = handshakeVersion
	if badVersion != 0 {
		hello[0] = badVersion
	}
	if !zeroPub {
		hello[1] = 9 // X25519 base point: valid non-low-order public key
	}
	copy(hello[1+x25519PublicSize:], ek)
	return hello
}

func TestServerHandshakeErrors(t *testing.T) {
	ctx := context.Background()
	want := errors.New("pc error")

	// Read error.
	pc := &fakePacketConn{readFn: func(context.Context) ([]byte, error) { return nil, want }}
	if _, _, err := serverHandshake(ctx, pc, nil); !errors.Is(err, errHandshake) {
		t.Fatalf("read error = %v", err)
	}

	// Wrong size.
	pc = &fakePacketConn{readFn: func(context.Context) ([]byte, error) { return []byte{1}, nil }}
	if _, _, err := serverHandshake(ctx, pc, nil); !errors.Is(err, errHandshake) {
		t.Fatalf("size error = %v", err)
	}

	// Wrong version.
	badVer := makeTestClientHello(t, 2, false)
	pc = &fakePacketConn{readFn: func(context.Context) ([]byte, error) { return badVer, nil }}
	if _, _, err := serverHandshake(ctx, pc, nil); !errors.Is(err, errHandshake) {
		t.Fatalf("version error = %v", err)
	}

	// Invalid low-order X25519 public key.
	zeroPub := makeTestClientHello(t, 0, true)
	pc = &fakePacketConn{readFn: func(context.Context) ([]byte, error) { return zeroPub, nil }}
	if _, _, err := serverHandshake(ctx, pc, nil); !errors.Is(err, errHandshake) {
		t.Fatalf("x25519 error = %v", err)
	}

	// Invalid ML-KEM encapsulation key.
	invalidEK := makeTestClientHello(t, 0, false)
	for i := 1 + x25519PublicSize; i < 1+x25519PublicSize+mlkem768PubSize; i++ {
		invalidEK[i] = 0xff
	}
	pc = &fakePacketConn{readFn: func(context.Context) ([]byte, error) { return invalidEK, nil }}
	if _, _, err := serverHandshake(ctx, pc, nil); !errors.Is(err, errHandshake) {
		t.Fatalf("mlkem key error = %v", err)
	}

	// Write error after a valid hello.
	valid := makeTestClientHello(t, 0, false)
	pc = &fakePacketConn{
		readFn:  func(context.Context) ([]byte, error) { return valid, nil },
		writeFn: func(context.Context, []byte) error { return want },
	}
	if _, _, err := serverHandshake(ctx, pc, nil); !errors.Is(err, errHandshake) {
		t.Fatalf("write error = %v", err)
	}
}

func TestClientHandshakeErrors(t *testing.T) {
	ctx := context.Background()
	want := errors.New("pc error")

	// Write error.
	pc := &fakePacketConn{writeFn: func(context.Context, []byte) error { return want }}
	if _, _, err := clientHandshake(ctx, pc, nil); !errors.Is(err, errHandshake) {
		t.Fatalf("write error = %v", err)
	}

	// Read error.
	pc = &fakePacketConn{readFn: func(context.Context) ([]byte, error) { return nil, want }}
	if _, _, err := clientHandshake(ctx, pc, nil); !errors.Is(err, errHandshake) {
		t.Fatalf("read error = %v", err)
	}

	// Bad server hello size.
	pc = &fakePacketConn{readFn: func(context.Context) ([]byte, error) { return []byte{1}, nil }}
	if _, _, err := clientHandshake(ctx, pc, nil); !errors.Is(err, errHandshake) {
		t.Fatalf("size error = %v", err)
	}

	// Bad server hello version.
	badVersion := make([]byte, serverHelloSize)
	badVersion[0] = 9
	pc = &fakePacketConn{readFn: func(context.Context) ([]byte, error) { return badVersion, nil }}
	if _, _, err := clientHandshake(ctx, pc, nil); !errors.Is(err, errHandshake) {
		t.Fatalf("version error = %v", err)
	}

	// Respond with a valid server hello except for a low-order X25519 key.
	var clientHello []byte
	pc = &fakePacketConn{
		writeFn: func(_ context.Context, p []byte) error {
			clientHello = append([]byte(nil), p...)
			return nil
		},
		readFn: func(context.Context) ([]byte, error) {
			ekBytes := clientHello[1+x25519PublicSize : 1+x25519PublicSize+mlkem768PubSize]
			ek, err := mlkem.NewEncapsulationKey768(ekBytes)
			if err != nil {
				return nil, err
			}
			_, ct := ek.Encapsulate()
			serverHello := make([]byte, serverHelloSize)
			serverHello[0] = handshakeVersion
			// X25519 public key left as all zeros (low-order point).
			copy(serverHello[1+x25519PublicSize:], ct)
			binary.LittleEndian.PutUint64(serverHello[serverHelloSize-handshakeRandom:], 7)
			return serverHello, nil
		},
	}
	if _, _, err := clientHandshake(ctx, pc, nil); !errors.Is(err, errHandshake) {
		t.Fatalf("x25519 error = %v", err)
	}
}

func TestReadHandshakeMessageError(t *testing.T) {
	want := errors.New("read fail")
	pc := &fakePacketConn{readFn: func(context.Context) ([]byte, error) { return nil, want }}
	if _, err := readHandshakeMessage(context.Background(), pc); !errors.Is(err, errHandshake) {
		t.Fatalf("readHandshakeMessage error = %v", err)
	}
}
