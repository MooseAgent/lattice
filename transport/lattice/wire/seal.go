package wire

import (
	"crypto/rand"
	"errors"
	"slices"

	"golang.org/x/crypto/chacha20poly1305"
)

var errAuth = errors.New("lattice: authentication failed")

var helloLabel = []byte("lattice hello v1")

const (
	nonceLen = chacha20poly1305.NonceSizeX
	HelloLen = len(ID{}) + nonceLen + chacha20poly1305.Overhead
)

func seal(key Key, ad, plaintext []byte) []byte {
	aead, _ := chacha20poly1305.NewX(key[:])
	out := make([]byte, nonceLen, nonceLen+len(plaintext)+aead.Overhead())
	rand.Read(out)
	return aead.Seal(out, out, plaintext, ad)
}

func open(key Key, ad, b []byte) ([]byte, error) {
	aead, _ := chacha20poly1305.NewX(key[:])
	if len(b) < nonceLen+aead.Overhead() {
		return nil, errAuth
	}
	plaintext, err := aead.Open(nil, b[:nonceLen], b[nonceLen:], ad)
	if err != nil {
		return nil, errAuth
	}
	return plaintext, nil
}

func idAD(label []byte, id ID) []byte { return slices.Concat(label, id[:]) }

// hello: id | nonce | tag over empty plaintext; proves the client holds its key.
func SealHello(id ID, key Key) []byte {
	return slices.Concat(id[:], seal(key, idAD(helloLabel, id), nil))
}

func OpenHello(b []byte, keyOf func(ID) (Key, bool)) (ID, error) {
	id, rest, err := SplitAddressed(b)
	if err != nil || len(b) != HelloLen {
		return ID{}, errAuth
	}
	key, ok := keyOf(id)
	if !ok {
		return ID{}, errAuth
	}
	if _, err = open(key, idAD(helloLabel, id), rest); err != nil {
		return ID{}, err
	}
	return id, nil
}
