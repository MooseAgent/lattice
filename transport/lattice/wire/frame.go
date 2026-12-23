package wire

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"slices"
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

// Largest frame body each end may send. A reader holds its peer to it, so a
// length field alone makes no one set memory aside.
const (
	// the netmap
	MaxHubFrame = 1 << 20
	// a relayed IP packet behind the ID it goes to
	MaxClientFrame = len(ID{}) + 1<<16
)

// ReadBuffer holds many frames per read at high rates.
const ReadBuffer = 64 << 10

type Frame struct {
	Type FrameType
	Body []byte
	// Raw is the frame as encoded. Body is its tail, so a frame whose body is
	// rewritten in place can be sent on without a copy.
	Raw []byte
}

// frame: type u8 | body length uvarint | body
func ReadFrame(r *bufio.Reader, limit int) (Frame, error) {
	t, err := r.ReadByte()
	if err != nil {
		return Frame{}, err
	}
	n, err := binary.ReadUvarint(r)
	if err != nil {
		return Frame{}, err
	}
	if n > uint64(limit) {
		return Frame{}, errors.New("frame too large")
	}
	raw := make([]byte, 0, 1+binary.MaxVarintLen32+int(n))
	raw = binary.AppendUvarint(append(raw, t), n)
	header := len(raw)
	raw = raw[:header+int(n)]
	if _, err = io.ReadFull(r, raw[header:]); err != nil {
		return Frame{}, err
	}
	return Frame{Type: FrameType(t), Body: raw[header:], Raw: raw}, nil
}

func AppendFrame(dst []byte, t FrameType, parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	dst = slices.Grow(dst, 1+binary.MaxVarintLen64+n)
	dst = append(dst, byte(t))
	dst = binary.AppendUvarint(dst, uint64(n))
	for _, p := range parts {
		dst = append(dst, p...)
	}
	return dst
}

// relay and signal bodies: peer ID | payload. hub swaps destination for source.
func SplitAddressed(body []byte) (ID, []byte, error) {
	var id ID
	if len(body) < len(id) {
		return id, nil, errors.New("frame too short for a peer ID")
	}
	copy(id[:], body)
	return id, body[len(id):], nil
}
