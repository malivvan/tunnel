package tunnel

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	aeadKeySize   = chacha20poly1305.KeySize
	aeadNonceSize = chacha20poly1305.NonceSizeX // 24 bytes
	aeadOverhead  = chacha20poly1305.Overhead   // 16 bytes
)

var errAEADOpen = errors.New("tunnel: message authentication failed")

// xnonce builds the 24-byte XChaCha20 nonce for a message sequence number.
// The key is unique per direction and connection, so the remaining nonce bits
// stay zero.
func xnonce(seq uint64) [aeadNonceSize]byte {
	var nonce [aeadNonceSize]byte
	binary.BigEndian.PutUint64(nonce[16:24], seq)
	return nonce
}

func newXAEAD(key *[32]byte) cipher.AEAD {
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		panic(err)
	}
	return aead
}

// sealXChaCha20Poly1305 encrypts plaintext with XChaCha20-Poly1305 and
// returns ciphertext||tag.
func sealXChaCha20Poly1305(key *[32]byte, nonce [aeadNonceSize]byte, plaintext, aad []byte) []byte {
	return sealXChaCha20Poly1305Into(nil, key, nonce, plaintext, aad)
}

// sealXChaCha20Poly1305Into is sealXChaCha20Poly1305 using dst as storage
// (after resetting its length to zero).
func sealXChaCha20Poly1305Into(dst []byte, key *[32]byte, nonce [aeadNonceSize]byte, plaintext, aad []byte) []byte {
	return newXAEAD(key).Seal(dst[:0], nonce[:], plaintext, aad)
}

// openXChaCha20Poly1305 verifies and decrypts ciphertext||tag.
func openXChaCha20Poly1305(key *[32]byte, nonce [aeadNonceSize]byte, ciphertext, aad []byte) ([]byte, error) {
	if len(ciphertext) < aeadOverhead {
		return nil, errAEADOpen
	}
	buf := append([]byte(nil), ciphertext...)
	return openXChaCha20Poly1305InPlace(key, nonce, buf, aad)
}

// openXChaCha20Poly1305InPlace verifies and decrypts ciphertext||tag in place.
// The caller must own ciphertext.
func openXChaCha20Poly1305InPlace(key *[32]byte, nonce [aeadNonceSize]byte, ciphertext, aad []byte) ([]byte, error) {
	if len(ciphertext) < aeadOverhead {
		return nil, errAEADOpen
	}
	out, err := newXAEAD(key).Open(ciphertext[:0], nonce[:], ciphertext, aad)
	if err != nil {
		return nil, errAEADOpen
	}
	return out, nil
}
