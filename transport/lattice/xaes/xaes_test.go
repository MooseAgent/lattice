package xaes

import (
	"bytes"
	"crypto/sha3"
	"encoding/hex"
	"testing"
)

// the vectors of the specification
func TestVectors(t *testing.T) {
	nonce, plaintext := []byte("ABCDEFGHIJKLMNOPQRSTUVWX"), []byte("XAES-256-GCM")
	for _, v := range []struct {
		key             byte
		aad, ciphertext string
	}{
		{0x01, "", "ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271"},
		// the first bit of the CMAC subkey's source is set
		{0x03, "c2sp.org/XAES-256-GCM", "986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d"},
	} {
		k := New([KeySize]byte(bytes.Repeat([]byte{v.key}, KeySize)))
		sealed := k.Seal(nil, nonce, plaintext, []byte(v.aad))
		if got := hex.EncodeToString(sealed); got != v.ciphertext {
			t.Errorf("key %#x: %s", v.key, got)
		}
		if opened, err := k.Open(nil, nonce, sealed, []byte(v.aad)); err != nil || !bytes.Equal(opened, plaintext) {
			t.Errorf("key %#x: opened %q: %v", v.key, opened, err)
		}
	}
}

// the specification's accumulated test: random inputs from one SHAKE-128
// stream, all ciphertexts into another.
func TestAccumulated(t *testing.T) {
	for _, run := range []struct {
		iterations int
		digest     string
	}{
		{10_000, "e6b9edf2df6cec60c8cbd864e2211b597fb69a529160cd040d56c0c210081939"},
		{1_000_000, "2163ae1445985a30b60585ee67daa55674df06901b890593e824b8a7c885ab15"},
	} {
		if testing.Short() && run.iterations > 10_000 {
			continue
		}
		source, digest := sha3.NewSHAKE128(), sha3.NewSHAKE128()
		read := func(n int) []byte {
			b := make([]byte, n)
			source.Read(b)
			return b
		}
		for range run.iterations {
			key, nonce := read(KeySize), read(NonceSize)
			plaintext := read(int(read(1)[0]))
			aad := read(int(read(1)[0]))
			k := New([KeySize]byte(key))
			sealed := k.Seal(nil, nonce, plaintext, aad)
			if opened, err := k.Open(nil, nonce, sealed, aad); err != nil || !bytes.Equal(opened, plaintext) {
				t.Fatal("sealed message does not open")
			}
			digest.Write(sealed)
		}
		if got := hex.EncodeToString(read32(digest)); got != run.digest {
			t.Errorf("%d iterations: %s", run.iterations, got)
		}
	}
}

func read32(d *sha3.SHAKE) []byte {
	out := make([]byte, 32)
	d.Read(out)
	return out
}

func TestAKeptAEADSealsAsTheWholeNonceDoes(t *testing.T) {
	k := New([KeySize]byte(bytes.Repeat([]byte{7}, KeySize)))
	nonce := []byte("first half..second half.")
	kept := k.Derive([NonceSize / 2]byte(nonce))
	for _, second := range []string{"second half.", "another one."} {
		copy(nonce[NonceSize/2:], second)
		whole := k.Seal(nil, nonce, []byte("packet"), []byte("header"))
		if got := kept.Seal(nil, []byte(second), []byte("packet"), []byte("header")); !bytes.Equal(got, whole) {
			t.Errorf("%q: %x, want %x", second, got, whole)
		}
	}
}

func BenchmarkDerive(b *testing.B) {
	k := New([KeySize]byte{})
	var context [NonceSize / 2]byte
	b.ReportAllocs()
	for b.Loop() {
		context[0]++
		k.Derive(context)
	}
}
