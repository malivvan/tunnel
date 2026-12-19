package tunnel

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestXChaCha20Poly1305Vector(t *testing.T) {
	key, _ := hex.DecodeString("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	nonceBytes, _ := hex.DecodeString("404142434445464748494a4b4c4d4e4f5051525354555657")
	aad, _ := hex.DecodeString("50515253c0c1c2c3c4c5c6c7")
	want, _ := hex.DecodeString("bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff921f9664c97637da9768812f615c68b13b52ec0875924c1c7987947deafd8780acf49")
	plaintext := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")

	var keyArr [32]byte
	copy(keyArr[:], key)
	var nonce [24]byte
	copy(nonce[:], nonceBytes)

	got, err := sealXChaCha20Poly1305(&keyArr, nonce, plaintext, aad)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("seal mismatch:\n got %x\nwant %x", got, want)
	}

	opened, err := openXChaCha20Poly1305(&keyArr, nonce, got, aad)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Fatalf("open mismatch: got %q", opened)
	}

	// Tampering must fail authentication.
	tampered := append([]byte(nil), got...)
	tampered[0] ^= 0x80
	if _, err := openXChaCha20Poly1305(&keyArr, nonce, tampered, aad); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
	// Different AAD must fail authentication.
	if _, err := openXChaCha20Poly1305(&keyArr, nonce, got, []byte("other")); err == nil {
		t.Fatal("different additional data accepted")
	}
}

func TestXNonceUnique(t *testing.T) {
	seen := make(map[[24]byte]bool)
	for i := uint64(0); i < 1000; i++ {
		n := xnonce(i)
		if seen[n] {
			t.Fatalf("duplicate nonce at %d", i)
		}
		seen[n] = true
	}
}
