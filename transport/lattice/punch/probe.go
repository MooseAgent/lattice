package punch

import (
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

// wire: [0] random, top 2 bits clear | [1:25] nonce | [25:29] sender^mask |
// sealed(type, txid, [ip16 port2 if pong], zero pad).
// top bits clear: never valid QUIC v1 (fixed bit 0x40). STUN also starts 00
// but has cookie at [4:8]; probes never do.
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
	headerLen     = 1 + chacha20poly1305.NonceSizeX + 4
	payloadMinLen = 1 + len(TxID{})
	addrLen       = 18
	MinProbeLen   = headerLen + payloadMinLen + chacha20poly1305.Overhead
	MaxProbeLen   = 1200
	stunCookie    = 0x2112A442
)

type Keys interface {
	LocalID() uint32
	MeshKey() []byte
	PairKey(peer uint32) ([]byte, bool)
}

func DerivePairKey(secret []byte, a, b uint32) []byte {
	lo, hi := min(a, b), max(a, b)
	var info [len("lattice punch pair v1") + 8]byte
	n := copy(info[:], "lattice punch pair v1")
	binary.BigEndian.PutUint32(info[n:], lo)
	binary.BigEndian.PutUint32(info[n+4:], hi)
	key := make([]byte, chacha20poly1305.KeySize)
	if _, err := io.ReadFull(hkdf.New(sha256.New, secret, nil, info[:]), key); err != nil {
		panic(err)
	}
	return key
}

func IsSTUN(b []byte) bool {
	return len(b) >= 20 && b[0]&0xC0 == 0 && binary.BigEndian.Uint32(b[4:8]) == stunCookie
}

func MaybeProbe(b []byte) bool {
	return len(b) >= MinProbeLen && b[0]&0xC0 == 0 && !IsSTUN(b)
}

var (
	errShort   = errors.New("punch: probe too short")
	errNotOurs = errors.New("punch: not a probe")
	errNoKey   = errors.New("punch: unknown sender")
	errAuth    = errors.New("punch: authentication failed")
	errType    = errors.New("punch: unknown message type")
)

func idMask(meshKey, nonce []byte) uint32 {
	mac := hmac.New(sha256.New, meshKey)
	mac.Write(nonce)
	return binary.BigEndian.Uint32(mac.Sum(nil)[:4])
}

func Encode(keys Keys, peer uint32, m Message, size int, random io.Reader) ([]byte, error) {
	if random == nil {
		random = rand.Reader
	}
	key, ok := keys.PairKey(peer)
	if !ok {
		return nil, errNoKey
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	payloadLen := payloadMinLen
	if m.Type == MsgPong {
		payloadLen += addrLen
	}
	total := min(max(size, headerLen+payloadLen+aead.Overhead()), MaxProbeLen)
	out := make([]byte, headerLen, total)
	for {
		if _, err := io.ReadFull(random, out[:headerLen-4]); err != nil {
			return nil, err
		}
		out[0] &= 0x3F
		if binary.BigEndian.Uint32(out[4:8]) != stunCookie {
			break
		}
	}
	nonce := out[1 : 1+chacha20poly1305.NonceSizeX]
	binary.BigEndian.PutUint32(out[headerLen-4:], keys.LocalID()^idMask(keys.MeshKey(), nonce))

	payload := make([]byte, total-headerLen-aead.Overhead())
	payload[0] = byte(m.Type)
	copy(payload[1:], m.TxID[:])
	if m.Type == MsgPong {
		ip := m.Observed.Addr().As16()
		copy(payload[payloadMinLen:], ip[:])
		binary.BigEndian.PutUint16(payload[payloadMinLen+16:], m.Observed.Port())
	}
	return aead.Seal(out, nonce, payload, out[:headerLen]), nil
}

func Decode(keys Keys, b []byte) (uint32, Message, error) {
	if len(b) < MinProbeLen {
		return 0, Message{}, errShort
	}
	if !MaybeProbe(b) {
		return 0, Message{}, errNotOurs
	}
	nonce := b[1 : 1+chacha20poly1305.NonceSizeX]
	sender := binary.BigEndian.Uint32(b[headerLen-4:headerLen]) ^ idMask(keys.MeshKey(), nonce)
	key, ok := keys.PairKey(sender)
	if !ok {
		return 0, Message{}, errNoKey
	}
	var aead cipher.AEAD
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return 0, Message{}, err
	}
	payload, err := aead.Open(nil, nonce, b[headerLen:], b[:headerLen])
	if err != nil {
		return 0, Message{}, errAuth
	}
	var m Message
	m.Type = MsgType(payload[0])
	copy(m.TxID[:], payload[1:payloadMinLen])
	switch m.Type {
	case MsgPing:
	case MsgPong:
		if len(payload) < payloadMinLen+addrLen {
			return 0, Message{}, errShort
		}
		ip := netip.AddrFrom16([16]byte(payload[payloadMinLen : payloadMinLen+16])).Unmap()
		m.Observed = netip.AddrPortFrom(ip, binary.BigEndian.Uint16(payload[payloadMinLen+16:]))
	default:
		return 0, Message{}, errType
	}
	return sender, m, nil
}
