package tunnel

import (
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	"github.com/malivvan/tunnel/internal/crypto/hkdf"
)

const (
	handshakeVersion = 1

	x25519PublicSize = 32
	mlkem768PubSize  = 1184
	mlkem768CtSize   = 1088
	handshakeRandom  = 16

	clientHelloSize = 1 + x25519PublicSize + mlkem768PubSize + handshakeRandom
	serverHelloSize = 1 + x25519PublicSize + mlkem768CtSize + handshakeRandom

	keyDerivationInfo = "malivvan-tunnel v1"
)

var errHandshake = errors.New("tunnel: handshake failed")

// clientHandshake performs the client side of the hybrid X25519 + ML-KEM-768
// key exchange over a packet connection. It returns the keys used to decrypt
// incoming messages and encrypt outgoing messages.
func clientHandshake(ctx context.Context, pc packetConn, psk []byte) (readKey, writeKey [32]byte, err error) {
	curve := ecdh.X25519()
	xPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return readKey, writeKey, fmt.Errorf("%w: x25519 key: %v", errHandshake, err)
	}
	xPub := xPriv.PublicKey().Bytes()

	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return readKey, writeKey, fmt.Errorf("%w: ml-kem key: %v", errHandshake, err)
	}
	ekBytes := dk.EncapsulationKey().Bytes()
	clientHello := make([]byte, clientHelloSize)
	off := 0
	clientHello[off] = handshakeVersion
	off++
	copy(clientHello[off:off+x25519PublicSize], xPub)
	off += x25519PublicSize
	copy(clientHello[off:off+mlkem768PubSize], ekBytes)
	off += mlkem768PubSize
	clientRandom := clientHello[off : off+handshakeRandom]
	if _, err := io.ReadFull(rand.Reader, clientRandom); err != nil {
		return readKey, writeKey, fmt.Errorf("%w: random: %v", errHandshake, err)
	}

	if err := pc.WritePacket(ctx, clientHello); err != nil {
		return readKey, writeKey, fmt.Errorf("%w: write client hello: %v", errHandshake, err)
	}

	serverHello, err := readHandshakeMessage(ctx, pc)
	if err != nil {
		return readKey, writeKey, err
	}
	if len(serverHello) != serverHelloSize {
		return readKey, writeKey, fmt.Errorf("%w: unexpected server hello size %d", errHandshake, len(serverHello))
	}
	if serverHello[0] != handshakeVersion {
		return readKey, writeKey, fmt.Errorf("%w: unsupported version %d", errHandshake, serverHello[0])
	}
	off = 1
	serverPubBytes := serverHello[off : off+x25519PublicSize]
	off += x25519PublicSize
	ct := serverHello[off : off+mlkem768CtSize]
	off += mlkem768CtSize
	serverRandom := serverHello[off : off+handshakeRandom]

	serverPub, err := curve.NewPublicKey(serverPubBytes)
	if err != nil {
		return readKey, writeKey, fmt.Errorf("%w: invalid x25519 public key", errHandshake)
	}
	xShared, err := xPriv.ECDH(serverPub)
	if err != nil {
		return readKey, writeKey, fmt.Errorf("%w: invalid x25519 public key", errHandshake)
	}
	// ct is always mlkem768CtSize bytes, so Decapsulate cannot fail.
	mlShared, _ := dk.Decapsulate(ct)

	c2s, s2c := deriveSessionKeys(clientHello, serverHello, clientRandom, serverRandom, xShared, mlShared, psk)
	return s2c, c2s, nil
}

// serverHandshake performs the server side of the hybrid exchange. It returns
// the keys used to decrypt incoming messages and encrypt outgoing messages.
func serverHandshake(ctx context.Context, pc packetConn, psk []byte) (readKey, writeKey [32]byte, err error) {
	clientHello, err := readHandshakeMessage(ctx, pc)
	if err != nil {
		return readKey, writeKey, err
	}
	if len(clientHello) != clientHelloSize {
		return readKey, writeKey, fmt.Errorf("%w: unexpected client hello size %d", errHandshake, len(clientHello))
	}
	if clientHello[0] != handshakeVersion {
		return readKey, writeKey, fmt.Errorf("%w: unsupported version %d", errHandshake, clientHello[0])
	}
	off := 1
	clientPubBytes := clientHello[off : off+x25519PublicSize]
	off += x25519PublicSize
	ekBytes := clientHello[off : off+mlkem768PubSize]
	off += mlkem768PubSize
	clientRandom := clientHello[off : off+handshakeRandom]

	clientEK, err := mlkem.NewEncapsulationKey768(ekBytes)
	if err != nil {
		return readKey, writeKey, fmt.Errorf("%w: ml-kem public key: %v", errHandshake, err)
	}
	mlShared, ct := clientEK.Encapsulate()

	curve := ecdh.X25519()
	xPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return readKey, writeKey, fmt.Errorf("%w: x25519 key: %v", errHandshake, err)
	}
	xPub := xPriv.PublicKey().Bytes()
	clientPub, err := curve.NewPublicKey(clientPubBytes)
	if err != nil {
		return readKey, writeKey, fmt.Errorf("%w: invalid x25519 public key", errHandshake)
	}
	xShared, err := xPriv.ECDH(clientPub)
	if err != nil {
		return readKey, writeKey, fmt.Errorf("%w: invalid x25519 public key", errHandshake)
	}

	serverHello := make([]byte, serverHelloSize)
	off = 0
	serverHello[off] = handshakeVersion
	off++
	copy(serverHello[off:off+x25519PublicSize], xPub)
	off += x25519PublicSize
	copy(serverHello[off:off+mlkem768CtSize], ct)
	off += mlkem768CtSize
	serverRandom := serverHello[off : off+handshakeRandom]
	if _, err := io.ReadFull(rand.Reader, serverRandom); err != nil {
		return readKey, writeKey, fmt.Errorf("%w: random: %v", errHandshake, err)
	}

	if err := pc.WritePacket(ctx, serverHello); err != nil {
		return readKey, writeKey, fmt.Errorf("%w: write server hello: %v", errHandshake, err)
	}

	c2s, s2c := deriveSessionKeys(clientHello, serverHello, clientRandom, serverRandom, xShared, mlShared, psk)
	return c2s, s2c, nil
}

func readHandshakeMessage(ctx context.Context, pc packetConn) ([]byte, error) {
	data, err := pc.ReadPacket(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: read message: %v", errHandshake, err)
	}
	return data, nil
}

func deriveSessionKeys(clientHello, serverHello, clientRandom, serverRandom, xShared, mlShared, psk []byte) (c2s, s2c [32]byte) {
	secret := make([]byte, 0, len(xShared)+len(mlShared)+len(psk))
	secret = append(secret, xShared...)
	secret = append(secret, mlShared...)
	secret = append(secret, psk...)

	transcript := sha256.New()
	transcript.Write(clientHello)
	transcript.Write(serverHello)
	var salt [sha256.Size]byte
	copy(salt[:], transcript.Sum(nil))

	info := make([]byte, 0, len(keyDerivationInfo)+len(clientRandom)+len(serverRandom))
	info = append(info, keyDerivationInfo...)
	info = append(info, clientRandom...)
	info = append(info, serverRandom...)

	// HKDF-Expand with SHA-256 can produce well over 64 bytes without error.
	var out [64]byte
	_, _ = io.ReadFull(hkdf.New(sha256.New, secret, salt[:], info), out[:])
	copy(c2s[:], out[:32])
	copy(s2c[:], out[32:])
	return c2s, s2c
}
