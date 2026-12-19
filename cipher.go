package tunnel

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"

	"github.com/malivvan/tunnel/internal/crypto/chacha20"
	"github.com/malivvan/tunnel/internal/crypto/poly1305"
)

const (
	aeadKeySize   = 32
	aeadNonceSize = chacha20.NonceSizeX // 24 bytes
	aeadOverhead  = poly1305.TagSize    // 16 bytes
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

// poly1305Tag computes the AEAD Poly1305 tag over additional data and
// ciphertext according to RFC 8439 section 2.8.
func poly1305Tag(key *[32]byte, aad, ciphertext []byte) [poly1305.TagSize]byte {
	var tag [poly1305.TagSize]byte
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

// newXChaChaCipher creates the XChaCha20 stream cipher. The key and nonce are
// fixed-size arrays, so the only possible error (wrong sizes) cannot occur.
func newXChaChaCipher(key *[32]byte, nonce [aeadNonceSize]byte) *chacha20.Cipher {
	c, _ := chacha20.NewUnauthenticatedCipher(key[:], nonce[:])
	return c
}

// sealXChaCha20Poly1305 encrypts plaintext with XChaCha20-Poly1305 and
// returns ciphertext||tag.
func sealXChaCha20Poly1305(key *[32]byte, nonce [aeadNonceSize]byte, plaintext, aad []byte) []byte {
	return sealXChaCha20Poly1305Into(nil, key, nonce, plaintext, aad)
}

// sealXChaCha20Poly1305Into is sealXChaCha20Poly1305 using dst as storage
// (after resetting its length to zero).
func sealXChaCha20Poly1305Into(dst []byte, key *[32]byte, nonce [aeadNonceSize]byte, plaintext, aad []byte) []byte {
	c := newXChaChaCipher(key, nonce)
	var polyKey [32]byte
	var zeros [32]byte
	c.XORKeyStream(polyKey[:], zeros[:])
	c.SetCounter(1)

	need := len(plaintext) + aeadOverhead
	if cap(dst) < need {
		dst = make([]byte, need)
	} else {
		dst = dst[:need]
	}
	c.XORKeyStream(dst[:len(plaintext)], plaintext)
	tag := poly1305Tag(&polyKey, aad, dst[:len(plaintext)])
	copy(dst[len(plaintext):], tag[:])
	return dst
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
	body := ciphertext[:len(ciphertext)-aeadOverhead]
	tag := ciphertext[len(ciphertext)-aeadOverhead:]

	c := newXChaChaCipher(key, nonce)
	var polyKey [32]byte
	var zeros [32]byte
	c.XORKeyStream(polyKey[:], zeros[:])
	expected := poly1305Tag(&polyKey, aad, body)
	if subtle.ConstantTimeCompare(expected[:], tag) != 1 {
		return nil, errAEADOpen
	}
	c.SetCounter(1)
	c.XORKeyStream(body, body)
	return body, nil
}
