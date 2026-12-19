// Package chacha20poly1305 implements RFC 8439 ChaCha20-Poly1305 and
// XChaCha20-Poly1305 using the internal chacha20 and poly1305 primitives.
package chacha20poly1305

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"

	"github.com/malivvan/tunnel/internal/crypto/chacha20"
	"github.com/malivvan/tunnel/internal/crypto/poly1305"
)

const (
	KeySize    = chacha20.KeySize
	NonceSize  = chacha20.NonceSize
	NonceSizeX = chacha20.NonceSizeX
	Overhead   = poly1305.TagSize
)

var errOpen = errors.New("chacha20poly1305: message authentication failed")

type aead struct {
	key        [KeySize]byte
	nonceSize  int
	hasCounter bool
}

func newAEAD(key []byte, nonceSize int) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, errors.New("chacha20poly1305: bad key length")
	}
	a := &aead{nonceSize: nonceSize}
	copy(a.key[:], key)
	return a, nil
}

// New creates a standard 12-byte nonce ChaCha20-Poly1305 AEAD.
func New(key []byte) (cipher.AEAD, error) { return newAEAD(key, NonceSize) }

// NewX creates a 24-byte nonce XChaCha20-Poly1305 AEAD.
func NewX(key []byte) (cipher.AEAD, error) { return newAEAD(key, NonceSizeX) }

func (a *aead) NonceSize() int { return a.nonceSize }
func (a *aead) Overhead() int  { return Overhead }

func (a *aead) polyKey(nonce []byte) ([32]byte, *chacha20.Cipher, error) {
	c, err := chacha20.NewUnauthenticatedCipher(a.key[:], nonce)
	if err != nil {
		return [32]byte{}, nil, err
	}
	var polyKey [32]byte
	var zeros [32]byte
	c.XORKeyStream(polyKey[:], zeros[:])
	c.SetCounter(1)
	return polyKey, c, nil
}

func aeadTag(key *[32]byte, aad, ciphertext []byte) [Overhead]byte {
	var tag [Overhead]byte
	mac := poly1305.New(key)
	var pad [16]byte
	if len(aad) > 0 {
		_, _ = mac.Write(aad)
		if rem := len(aad) % 16; rem != 0 {
			_, _ = mac.Write(pad[:16-rem])
		}
	}
	if len(ciphertext) > 0 {
		_, _ = mac.Write(ciphertext)
		if rem := len(ciphertext) % 16; rem != 0 {
			_, _ = mac.Write(pad[:16-rem])
		}
	}
	var lengths [16]byte
	binary.LittleEndian.PutUint64(lengths[0:8], uint64(len(aad)))
	binary.LittleEndian.PutUint64(lengths[8:16], uint64(len(ciphertext)))
	_, _ = mac.Write(lengths[:])
	mac.Sum(tag[:0])
	return tag
}

func (a *aead) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != a.nonceSize {
		panic("chacha20poly1305: bad nonce length passed to Seal")
	}
	if uint64(len(plaintext)) > (1<<38)-64 {
		panic("chacha20poly1305: plaintext too large")
	}
	polyKey, c, err := a.polyKey(nonce)
	if err != nil {
		panic(err)
	}
	ret, out := sliceForAppend(dst, len(plaintext)+Overhead)
	c.XORKeyStream(out[:len(plaintext)], plaintext)
	tag := aeadTag(&polyKey, additionalData, out[:len(plaintext)])
	copy(out[len(plaintext):], tag[:])
	return ret
}

func (a *aead) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != a.nonceSize {
		panic("chacha20poly1305: bad nonce length passed to Open")
	}
	if len(ciphertext) < Overhead {
		return nil, errOpen
	}
	body := ciphertext[:len(ciphertext)-Overhead]
	tag := ciphertext[len(ciphertext)-Overhead:]
	polyKey, c, err := a.polyKey(nonce)
	if err != nil {
		return nil, err
	}
	expected := aeadTag(&polyKey, additionalData, body)
	if subtle.ConstantTimeCompare(expected[:], tag) != 1 {
		return nil, errOpen
	}
	ret, out := sliceForAppend(dst, len(body))
	c.XORKeyStream(out, body)
	return ret, nil
}

func sliceForAppend(in []byte, n int) (head, tail []byte) {
	if total := len(in) + n; cap(in) >= total {
		head = in[:total]
	} else {
		head = make([]byte, total)
		copy(head, in)
	}
	tail = head[len(in):]
	return
}
