package wire

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"

	"golang.org/x/crypto/chacha20poly1305"
)

var errAuth = errors.New("lattice: authentication failed")

var (
	helloLabel        = []byte("lattice hello v1")
	reflectRequestTag = [4]byte{0, 'L', 'R', 'q'}
	reflectReplyTag   = [4]byte{0, 'L', 'R', 'p'}
)

const (
	nonceLen          = chacha20poly1305.NonceSizeX
	HelloLen          = len(ID{}) + nonceLen + chacha20poly1305.Overhead
	ReflectRequestLen = len(reflectRequestTag) + HelloLen
	reflectReplyLen   = len(reflectReplyTag) + nonceLen + 18 + chacha20poly1305.Overhead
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

func SealReflectRequest(id ID, key Key) []byte {
	return slices.Concat(reflectRequestTag[:], SealHello(id, key))
}

func IsReflectRequest(b []byte) bool {
	return len(b) == ReflectRequestLen && [4]byte(b[:4]) == reflectRequestTag
}

func OpenReflectRequest(b []byte, keyOf func(ID) (Key, bool)) (ID, Key, error) {
	if !IsReflectRequest(b) {
		return ID{}, Key{}, errAuth
	}
	var key Key
	id, err := OpenHello(b[len(reflectRequestTag):], func(id ID) (Key, bool) {
		k, ok := keyOf(id)
		key = k
		return k, ok
	})
	return id, key, err
}

func SealReflectReply(key Key, observed netip.AddrPort) []byte {
	addr := observed.Addr().As16()
	plaintext := binary.BigEndian.AppendUint16(addr[:], observed.Port())
	return slices.Concat(reflectReplyTag[:], seal(key, reflectReplyTag[:], plaintext))
}

func IsReflectReply(b []byte) bool {
	return len(b) == reflectReplyLen && [4]byte(b[:4]) == reflectReplyTag
}

func OpenReflectReply(key Key, b []byte) (netip.AddrPort, error) {
	if !IsReflectReply(b) {
		return netip.AddrPort{}, errAuth
	}
	plaintext, err := open(key, reflectReplyTag[:], b[len(reflectReplyTag):])
	if err != nil {
		return netip.AddrPort{}, err
	}
	addr := netip.AddrFrom16([16]byte(plaintext[:16])).Unmap()
	return netip.AddrPortFrom(addr, binary.BigEndian.Uint16(plaintext[16:])), nil
}
