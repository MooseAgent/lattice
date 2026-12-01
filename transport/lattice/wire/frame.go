package wire

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
)

type FrameType uint8

const (
	FrameHello FrameType = iota + 1
	FrameReject
	FrameNetmap
	FrameRelay
	FrameSignal
	FramePing
	FramePong
	// client to hub: endpoints JSON; hub to client: source ID | endpoints JSON, empty when gone
	FrameEndpoints
)

const MaxFrameSize = 1 << 20

type Frame struct {
	Type FrameType
	Body []byte
}

// frame: type u8 | body length uvarint | body
func ReadFrame(r *bufio.Reader) (Frame, error) {
	t, err := r.ReadByte()
	if err != nil {
		return Frame{}, err
	}
	n, err := binary.ReadUvarint(r)
	if err != nil {
		return Frame{}, err
	}
	if n > MaxFrameSize {
		return Frame{}, errors.New("lattice: frame too large")
	}
	body := make([]byte, n)
	if _, err = io.ReadFull(r, body); err != nil {
		return Frame{}, err
	}
	return Frame{Type: FrameType(t), Body: body}, nil
}

func AppendFrame(dst []byte, t FrameType, parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	dst = append(dst, byte(t))
	dst = binary.AppendUvarint(dst, uint64(n))
	for _, p := range parts {
		dst = append(dst, p...)
	}
	return dst
}

// relay and signal bodies: peer ID | payload; hub swaps destination for source.
func SplitAddressed(body []byte) (ID, []byte, error) {
	var id ID
	if len(body) < len(id) {
		return id, nil, errors.New("lattice: short addressed frame")
	}
	copy(id[:], body)
	return id, body[len(id):], nil
}
