package wire

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"slices"

	"github.com/sagernet/sing/common/buf"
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

// Frame is a frame as read. It lives in a pooled buffer: whoever has the
// frame last releases Raw, or hands it on.
type Frame struct {
	Type FrameType
	Body []byte
	// Raw is the frame as encoded. Body is its tail, so a frame whose body is
	// rewritten in place can be sent on without a copy.
	Raw *buf.Buffer
	// Arrived: the frame, or its end, came off the connection in this read.
	// Otherwise it lay in the buffer behind the frame before it, and arrived
	// when that one did.
	Arrived bool
}

const frameHeader = 1 + binary.MaxVarintLen64

// frame: type u8 | body length uvarint | body
func ReadFrame(r *bufio.Reader, limit int) (Frame, error) {
	buffered := r.Buffered()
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
	raw := buf.NewSize(frameHeader + int(n))
	raw.Truncate(len(binary.AppendUvarint(append(raw.FreeBytes()[:0], t), n)))
	body := raw.Extend(int(n))
	if _, err = io.ReadFull(r, body); err != nil {
		raw.Release()
		return Frame{}, err
	}
	return Frame{Type: FrameType(t), Body: body, Raw: raw, Arrived: buffered < raw.Len()}, nil
}

// RelayHeadroom: room in front of an IP packet for the frame that relays it.
const RelayHeadroom = 1 + 3 + len(ID{})

// Addressed takes over a buffer holding a payload and returns its frame for
// a peer: the same buffer where it has RelayHeadroom in front, a new one
// where it has not.
func Addressed(t FrameType, to ID, payload *buf.Buffer) *buf.Buffer {
	var room [frameHeader]byte
	head := binary.AppendUvarint(append(room[:0], byte(t)), uint64(len(to)+payload.Len()))
	if payload.Start() < len(head)+len(to) {
		frame := NewFrame(t, to[:], payload.Bytes())
		payload.Release()
		return frame
	}
	copy(payload.ExtendHeader(len(to)), to[:])
	copy(payload.ExtendHeader(len(head)), head)
	return payload
}

// NewFrame encodes a frame into a pooled buffer, for a queue that releases it.
func NewFrame(t FrameType, parts ...[]byte) *buf.Buffer {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	frame := buf.NewSize(frameHeader + n)
	frame.Truncate(len(AppendFrame(frame.FreeBytes()[:0], t, parts...)))
	return frame
}

func AppendFrame(dst []byte, t FrameType, parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	dst = slices.Grow(dst, frameHeader+n)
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
