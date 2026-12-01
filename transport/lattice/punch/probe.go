package punch

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

// layout: version | magic[4] | type | sender[4] | txid[12] | pong: ip16 port2 | zero pad.
// version has the top two bits clear, so QUIC v1 (fixed bit 0x40) never accepts a probe.
type MsgType uint8

const (
	MsgPing MsgType = 1
	MsgPong MsgType = 2
)

type Message struct {
	Type     MsgType
	TxID     TxID
	Observed netip.AddrPort
}

type TxID [12]byte

const (
	probeVersion = 0x01
	offMagic     = 1
	offType      = 5
	offSender    = 6
	offTxID      = 10
	offObserved  = 22
	MinProbeLen  = 40
	MaxProbeLen  = 1200
)

var probeMagic = [4]byte{'l', 't', 'p', 'b'}

var (
	errNotProbe = errors.New("punch: not a probe")
	errType     = errors.New("punch: unknown message type")
)

func MaybeProbe(b []byte) bool {
	return len(b) >= MinProbeLen && b[0] == probeVersion && [4]byte(b[offMagic:offType]) == probeMagic
}

// Encode pads to size, clamped to [MinProbeLen, MaxProbeLen].
func Encode(sender uint32, m Message, size int) []byte {
	out := make([]byte, min(max(size, MinProbeLen), MaxProbeLen))
	out[0] = probeVersion
	copy(out[offMagic:], probeMagic[:])
	out[offType] = byte(m.Type)
	binary.BigEndian.PutUint32(out[offSender:], sender)
	copy(out[offTxID:], m.TxID[:])
	if m.Type == MsgPong {
		ip := m.Observed.Addr().As16()
		copy(out[offObserved:], ip[:])
		binary.BigEndian.PutUint16(out[offObserved+16:], m.Observed.Port())
	}
	return out
}

func Decode(b []byte) (uint32, Message, error) {
	if !MaybeProbe(b) {
		return 0, Message{}, errNotProbe
	}
	m := Message{Type: MsgType(b[offType]), TxID: TxID(b[offTxID:offObserved])}
	switch m.Type {
	case MsgPing:
	case MsgPong:
		ip := netip.AddrFrom16([16]byte(b[offObserved : offObserved+16])).Unmap()
		m.Observed = netip.AddrPortFrom(ip, binary.BigEndian.Uint16(b[offObserved+16:]))
	default:
		return 0, Message{}, errType
	}
	return binary.BigEndian.Uint32(b[offSender:]), m, nil
}
