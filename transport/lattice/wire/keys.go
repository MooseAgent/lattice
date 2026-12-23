package wire

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"

	"lukechampine.com/blake3"
)

const KeySize = 32

type Key [KeySize]byte

func NewKey() Key {
	var k Key
	rand.Read(k[:])
	return k
}

func ParseKey(s string) (Key, error) {
	var k Key
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != KeySize {
		return k, errors.New("key must be 32 bytes in standard base64")
	}
	copy(k[:], b)
	return k, nil
}

func (k Key) String() string { return base64.StdEncoding.EncodeToString(k[:]) }

func (k Key) MarshalText() ([]byte, error) { return []byte(k.String()), nil }

func (k *Key) UnmarshalText(text []byte) error {
	parsed, err := ParseKey(string(text))
	if err != nil {
		return err
	}
	*k = parsed
	return nil
}

// every derived value: BLAKE3 keyed hash of a label, then the variable part
func derive(key Key, label string, parts ...[]byte) Key {
	h := blake3.New(KeySize, key[:])
	h.Write([]byte(label))
	for _, p := range parts {
		h.Write(p)
	}
	var k Key
	h.Sum(k[:0])
	return k
}

func ClientKey(master Key, id ID) Key { return derive(master, "lattice client v1", id[:]) }

func NodeKey(client Key) ed25519.PrivateKey {
	seed := derive(client, "lattice node v1")
	return ed25519.NewKeyFromSeed(seed[:])
}

func NodePublicKey(master Key, id ID) ed25519.PublicKey {
	return NodeKey(ClientKey(master, id)).Public().(ed25519.PublicKey)
}
