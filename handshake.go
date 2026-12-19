package tunnel

import (
	"context"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	"github.com/malivvan/crypto/hkdf"
	"github.com/malivvan/crypto/x25519"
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
	var xPriv, xPub x25519.Key
	if _, err := io.ReadFull(rand.Reader, xPriv[:]); err != nil {
		return readKey, writeKey, fmt.Errorf("%w: x25519 key: %v", errHandshake, err)
	}
	x25519.KeyGen(&xPub, &xPriv)

	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return readKey, writeKey, fmt.Errorf("%w: ml-kem key: %v", errHandshake, err)
	}
	ekBytes := dk.EncapsulationKey().Bytes()
	if len(ekBytes) != mlkem768PubSize {
		return readKey, writeKey, fmt.Errorf("%w: unexpected ml-kem public key size %d", errHandshake, len(ekBytes))
	}

	clientHello := make([]byte, clientHelloSize)
	off := 0
	clientHello[off] = handshakeVersion
	off++
	copy(clientHello[off:off+x25519PublicSize], xPub[:])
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
	var serverPub x25519.Key
	copy(serverPub[:], serverHello[off:off+x25519PublicSize])
	off += x25519PublicSize
	ct := serverHello[off : off+mlkem768CtSize]
	off += mlkem768CtSize
	serverRandom := serverHello[off : off+handshakeRandom]

	var xShared x25519.Key
	if ok := x25519.Shared(&xShared, &xPriv, &serverPub); !ok {
		return readKey, writeKey, fmt.Errorf("%w: invalid x25519 public key", errHandshake)
	}
	mlShared, err := dk.Decapsulate(ct)
	if err != nil {
		return readKey, writeKey, fmt.Errorf("%w: ml-kem decapsulation: %v", errHandshake, err)
	}

	c2s, s2c, err := deriveSessionKeys(clientHello, serverHello, clientRandom, serverRandom, xShared[:], mlShared, psk)
	if err != nil {
		return readKey, writeKey, err
	}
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
	var clientPub x25519.Key
	copy(clientPub[:], clientHello[off:off+x25519PublicSize])
	off += x25519PublicSize
	ekBytes := clientHello[off : off+mlkem768PubSize]
	off += mlkem768PubSize
	clientRandom := clientHello[off : off+handshakeRandom]

	clientEK, err := mlkem.NewEncapsulationKey768(ekBytes)
	if err != nil {
		return readKey, writeKey, fmt.Errorf("%w: ml-kem public key: %v", errHandshake, err)
	}
	mlShared, ct := clientEK.Encapsulate()
	if len(mlShared) != 32 || len(ct) != mlkem768CtSize {
		return readKey, writeKey, fmt.Errorf("%w: unexpected ml-kem encapsulation sizes", errHandshake)
	}

	var xPriv, xPub x25519.Key
	if _, err := io.ReadFull(rand.Reader, xPriv[:]); err != nil {
		return readKey, writeKey, fmt.Errorf("%w: x25519 key: %v", errHandshake, err)
	}
	x25519.KeyGen(&xPub, &xPriv)

	var xShared x25519.Key
	if ok := x25519.Shared(&xShared, &xPriv, &clientPub); !ok {
		return readKey, writeKey, fmt.Errorf("%w: invalid x25519 public key", errHandshake)
	}

	serverHello := make([]byte, serverHelloSize)
	off = 0
	serverHello[off] = handshakeVersion
	off++
	copy(serverHello[off:off+x25519PublicSize], xPub[:])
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

	c2s, s2c, err := deriveSessionKeys(clientHello, serverHello, clientRandom, serverRandom, xShared[:], mlShared, psk)
	if err != nil {
		return readKey, writeKey, err
	}
	return c2s, s2c, nil
}

func readHandshakeMessage(ctx context.Context, pc packetConn) ([]byte, error) {
	data, err := pc.ReadPacket(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: read message: %v", errHandshake, err)
	}
	return data, nil
}

func deriveSessionKeys(clientHello, serverHello, clientRandom, serverRandom, xShared, mlShared, psk []byte) (c2s, s2c [32]byte, err error) {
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

	var out [64]byte
	if _, err := io.ReadFull(hkdf.New(sha256.New, secret, salt[:], info), out[:]); err != nil {
		return c2s, s2c, fmt.Errorf("%w: key derivation: %v", errHandshake, err)
	}
	copy(c2s[:], out[:32])
	copy(s2c[:], out[32:])
	return c2s, s2c, nil
}
