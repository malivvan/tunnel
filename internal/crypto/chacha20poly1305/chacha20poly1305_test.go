package chacha20poly1305

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	key := make([]byte, KeySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	for _, newAEAD := range []func([]byte) (cipher.AEAD, error){New, NewX} {
		a, err := newAEAD(key)
		if err != nil {
			t.Fatal(err)
		}
		nonce := make([]byte, a.NonceSize())
		if _, err := rand.Read(nonce); err != nil {
			t.Fatal(err)
		}
		plaintext := []byte("hello chacha20poly1305")
		aad := []byte("associated")
		ciphertext := a.Seal(nil, nonce, plaintext, aad)
		got, err := a.Open(nil, nonce, ciphertext, aad)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, plaintext) {
			t.Fatalf("got %q", got)
		}
		ciphertext[0] ^= 1
		if _, err := a.Open(nil, nonce, ciphertext, aad); err == nil {
			t.Fatal("expected authentication failure")
		}
	}
	if _, err := New([]byte("short")); err == nil {
		t.Fatal("expected bad key error")
	}
}
