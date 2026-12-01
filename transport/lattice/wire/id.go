package wire

import (
	"bytes"
	"crypto/rand"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"strings"
)

type ID [20]byte

var idEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

const idTextLen = 32

func NewID() ID {
	var id ID
	rand.Read(id[:])
	return id
}

func ParseID(s string) (ID, error) {
	var id ID
	if len(s) != idTextLen || strings.ToLower(s) != s {
		return id, errors.New("lattice: ID must be 32 lowercase base32 characters")
	}
	n, err := idEncoding.Decode(id[:], []byte(strings.ToUpper(s)))
	if err != nil || n != len(id) {
		return ID{}, errors.New("lattice: bad ID encoding")
	}
	return id, nil
}

func (id ID) String() string { return strings.ToLower(idEncoding.EncodeToString(id[:])) }

func (id ID) IsZero() bool { return id == ID{} }

// punch peer number; the hub rejects registries where two IDs share one.
func (id ID) Short() uint32 { return binary.BigEndian.Uint32(id[:4]) }

func (id ID) Compare(other ID) int { return bytes.Compare(id[:], other[:]) }

func (id ID) MarshalText() ([]byte, error) { return []byte(id.String()), nil }

func (id *ID) UnmarshalText(text []byte) error {
	parsed, err := ParseID(string(text))
	if err != nil {
		return err
	}
	*id = parsed
	return nil
}
