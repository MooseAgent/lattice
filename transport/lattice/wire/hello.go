package wire

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"time"
)

const (
	helloLabel  = "lattice hello v1"
	helloWindow = 300

	HelloLen = len(ID{}) + 8 + KeySize
)

var (
	errAuth  = errors.New("authentication failed")
	errClock = errors.New("clock differs from the hub's by more than 5 minutes")
)

// hello: id | unix seconds | tag. the tag proves the client holds its key now.
func Hello(id ID, key Key, now time.Time) []byte {
	b := binary.BigEndian.AppendUint64(id[:], uint64(now.Unix()))
	tag := derive(key, helloLabel, b[len(id):])
	return append(b, tag[:]...)
}

func VerifyHello(b []byte, keyOf func(ID) (Key, bool), now time.Time) (ID, error) {
	id, rest, err := SplitAddressed(b)
	if err != nil || len(b) != HelloLen {
		return ID{}, errAuth
	}
	key, ok := keyOf(id)
	if !ok {
		return ID{}, errAuth
	}
	tag := derive(key, helloLabel, rest[:8])
	if subtle.ConstantTimeCompare(tag[:], rest[8:]) != 1 {
		return ID{}, errAuth
	}
	// seconds wrap: the difference is right across the wrap
	age := int64(uint64(now.Unix()) - binary.BigEndian.Uint64(rest))
	if age < -helloWindow || age > helloWindow {
		return ID{}, errClock
	}
	return id, nil
}
