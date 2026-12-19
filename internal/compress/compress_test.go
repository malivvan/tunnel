package compress

import (
	"bytes"
	"testing"
)

func TestRoundTripLevelFastest(t *testing.T) {
	inputs := [][]byte{
		nil,
		[]byte("short"),
		bytes.Repeat([]byte("compress block compression round trip data "), 64),
		bytes.Repeat([]byte("abcdefghij0123456789"), 3),
	}
	for _, in := range inputs {
		enc, err := Encode(nil, in, LevelFastest)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Decode(nil, enc)
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		if !bytes.Equal(got, in) {
			t.Fatalf("round trip mismatch: got %d bytes want %d", len(got), len(in))
		}
		n, err := DecodedLen(enc)
		if err != nil || n != len(in) {
			t.Fatalf("DecodedLen = %d, %v; want %d", n, err, len(in))
		}
		ok, size, err := IsCompressed(enc)
		if err != nil || !ok || size != len(in) {
			t.Fatalf("IsCompressed = %v, %d, %v", ok, size, err)
		}
	}
}

func TestTryEncodeAndAppend(t *testing.T) {
	compressible := bytes.Repeat([]byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), 32)
	if enc := TryEncode(nil, compressible, LevelFastest); enc == nil {
		t.Fatal("expected compressible data to be encoded")
	}
	incompressible := make([]byte, 128)
	for i := range incompressible {
		incompressible[i] = byte(i*i + i*7)
	}
	if enc := TryEncode(nil, incompressible, LevelFastest); enc != nil {
		if out, err := Decode(nil, enc); err != nil || !bytes.Equal(out, incompressible) {
			t.Fatalf("unexpected encoding result: %v", err)
		}
	}
	dst := []byte("prefix:")
	app, err := AppendEncoded(dst, compressible, LevelFastest)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(app, dst) {
		t.Fatalf("AppendEncoded did not preserve prefix")
	}
	out, err := Decode(nil, app[len(dst):])
	if err != nil || !bytes.Equal(out, compressible) {
		t.Fatalf("decode appended: %v", err)
	}
	if _, err := Encode(nil, compressible, LevelBalanced); err == nil {
		t.Fatal("expected unsupported level error")
	}
	if enc := TryEncode(nil, compressible, LevelBalanced); enc != nil {
		t.Fatal("expected nil for unsupported level")
	}
}

func TestDecodeCorruptInputs(t *testing.T) {
	if _, err := Decode(nil, nil); err == nil {
		t.Fatal("expected error for empty input")
	}
	if _, err := Decode(nil, []byte{1, 2, 3}); err == nil {
		t.Fatal("expected error for legacy block")
	}
	if _, err := Decode(nil, []byte{0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01}); err == nil {
		t.Fatal("expected error for oversized block")
	}
	enc, err := Encode(nil, bytes.Repeat([]byte("x"), 500), LevelFastest)
	if err != nil {
		t.Fatal(err)
	}
	bad := enc[:len(enc)/2]
	if _, err := Decode(nil, bad); err == nil {
		t.Fatal("expected corrupt input error")
	}
	// A block whose declared length does not match its payload.
	bad = append([]byte{0, 0xff, 0xff, 0xff, 0x0f}, 0, 0)
	if _, err := Decode(nil, bad); err == nil {
		t.Fatal("expected error for oversized declaration")
	}
	if _, err := AppendDecoded(nil, enc); err != nil {
		t.Fatal(err)
	}
}
