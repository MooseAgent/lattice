package wire

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"

	"golang.org/x/crypto/hkdf"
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
		return k, errors.New("lattice: key must be 32 bytes of standard base64")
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

func derive(secret []byte, label string, parts ...[]byte) Key {
	info := []byte(label)
	for _, p := range parts {
		info = append(info, p...)
	}
	var k Key
	if _, err := io.ReadFull(hkdf.New(sha256.New, secret, nil, info), k[:]); err != nil {
		panic(err)
	}
	return k
}

func ClientKey(master Key, id ID) Key { return derive(master[:], "lattice client v1", id[:]) }

func MeshKey(master Key) Key { return derive(master[:], "lattice mesh v1") }

func PairKey(master Key, a, b ID) Key {
	if a.Compare(b) > 0 {
		a, b = b, a
	}
	return derive(master[:], "lattice pair v1", a[:], b[:])
}

func NodeKey(client Key) ed25519.PrivateKey {
	seed := derive(client[:], "lattice node v1")
	return ed25519.NewKeyFromSeed(seed[:])
}

func NodePublicKey(master Key, id ID) ed25519.PublicKey {
	return NodeKey(ClientKey(master, id)).Public().(ed25519.PublicKey)
}
