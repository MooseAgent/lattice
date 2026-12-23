// Package session protects the IP packets two nodes exchange on a direct
// path. One handshake yields one session. The handshake's exporter gives it
// two indexes, which name it on the wire, and every key it will ever need,
// so a session rekeys without another message.
//
// packet: kind | index[4] | counter[8] | AES-256-GCM(IP packet) | tag[16]
//
// The whole header is authenticated. Index and counter together are the nonce.
package session

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"runtime"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/cpu"
)

const (
	// first byte of a packet. top two bits clear: QUIC v1 never accepts it.
	Kind     = 0x02
	Header   = 1 + 4 + 8
	Tag      = 16
	Overhead = Header + Tag

	// a key seals 2^24 packets. AES-GCM allows 2^28 of this size (RFC 9001, B.1).
	rangeBits = 24

	indexLabel = "lattice data index"
	keyLabel   = "lattice data key"
)

var (
	errShort  = errors.New("session: short packet")
	errReplay = errors.New("session: packet replayed or too old")
	errRange  = errors.New("session: key range out of reach")
)

// Exporter is tls.ConnectionState.ExportKeyingMaterial of the handshake.
type Exporter func(label string, context []byte, length int) ([]byte, error)

type Session struct {
	local, remote uint32
	out           sender
	in            receiver
}

// New derives the session of one handshake. Both ends call it with the same
// exporter and opposite roles.
func New(export Exporter, dialer bool) (*Session, error) {
	indexes, err := export(indexLabel, nil, 8)
	if err != nil {
		return nil, err
	}
	s := &Session{
		local:  binary.BigEndian.Uint32(indexes),
		remote: binary.BigEndian.Uint32(indexes[4:]),
		out:    sender{keys: keys{export: export, direction: 0}},
		in:     receiver{keys: keys{export: export, direction: 1}},
	}
	if !dialer {
		s.local, s.remote = s.remote, s.local
		s.out.direction, s.in.direction = 1, 0
	}
	return s, nil
}

// Index names the session in packets from the peer.
func (s *Session) Index() uint32 { return s.local }

// Index reads which session a datagram claims, if it is a data packet at all.
func Index(datagram []byte) (uint32, bool) {
	if len(datagram) < Overhead || datagram[0] != Kind {
		return 0, false
	}
	return binary.BigEndian.Uint32(datagram[1:]), true
}

// Seal turns room laid out as header | IP packet | tag into a datagram, in
// place. The caller leaves the first Header and the last Tag bytes free.
func (s *Session) Seal(datagram []byte) error {
	counter := s.out.counter.Add(1) - 1
	aead, err := s.out.key(counter >> rangeBits)
	if err != nil {
		return err
	}
	head, packet := datagram[:Header], datagram[Header:len(datagram)-Tag]
	head[0] = Kind
	binary.BigEndian.PutUint32(head[1:], s.remote)
	binary.BigEndian.PutUint64(head[5:], counter)
	aead.Seal(packet[:0], head[1:], packet, head)
	return nil
}

// Open decrypts a datagram in place and returns the IP packet within it.
// newest: no packet opened before was sent later, so where this one came
// from is where the peer is.
func (s *Session) Open(datagram []byte) (packet []byte, newest bool, err error) {
	if len(datagram) < Overhead {
		return nil, false, errShort
	}
	counter := binary.BigEndian.Uint64(datagram[5:])
	aead, err := s.in.key(counter)
	if err != nil {
		return nil, false, err
	}
	head, sealed := datagram[:Header], datagram[Header:]
	packet, err = aead.Open(sealed[:0], head[1:], sealed, head)
	if err != nil {
		return nil, false, err
	}
	newest, err = s.in.accept(counter)
	return packet, newest, err
}

type keys struct {
	export    Exporter
	direction byte
}

type ranged struct {
	number uint64
	aead   cipher.AEAD
}

func (k keys) derive(number uint64) (*ranged, error) {
	context := binary.BigEndian.AppendUint64([]byte{k.direction}, number)
	key, err := k.export(keyLabel, context, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &ranged{number: number, aead: aead}, nil
}

type sender struct {
	keys
	counter atomic.Uint64
	current atomic.Pointer[ranged]
}

func (s *sender) key(number uint64) (cipher.AEAD, error) {
	if current := s.current.Load(); current != nil && current.number == number {
		return current.aead, nil
	}
	derived, err := s.derive(number)
	if err != nil {
		return nil, err
	}
	s.current.Store(derived)
	return derived.aead, nil
}

type receiver struct {
	keys
	access sync.Mutex
	window window
	// the newest range seen and its two neighbours
	ranges [3]*ranged
}

// key refuses packets the window would, before any work is spent on them,
// and ranges beyond the next: a sender cannot skip one, and each costs a
// derivation.
func (r *receiver) key(counter uint64) (cipher.AEAD, error) {
	number := counter >> rangeBits
	r.access.Lock()
	defer r.access.Unlock()
	if !r.window.fresh(counter) {
		return nil, errReplay
	}
	slot := &r.ranges[number%uint64(len(r.ranges))]
	if *slot != nil && (*slot).number == number {
		return (*slot).aead, nil
	}
	if newest := r.window.next >> rangeBits; number > newest+1 {
		return nil, errRange
	}
	derived, err := r.derive(number)
	if err != nil {
		return nil, err
	}
	*slot = derived
	return derived.aead, nil
}

func (r *receiver) accept(counter uint64) (newest bool, err error) {
	r.access.Lock()
	defer r.access.Unlock()
	if !r.window.fresh(counter) {
		return false, errReplay
	}
	return r.window.mark(counter), nil
}

// Accelerated reports whether this CPU has instructions for AES-GCM. Without
// them it is slow and its timing depends on the key.
func Accelerated() bool {
	switch runtime.GOARCH {
	case "amd64":
		return cpu.X86.HasAES && cpu.X86.HasPCLMULQDQ
	case "arm64":
		return cpu.ARM64.HasAES && cpu.ARM64.HasPMULL
	case "s390x":
		return cpu.S390X.HasAES && cpu.S390X.HasAESGCM
	case "ppc64", "ppc64le":
		return true
	default:
		return false
	}
}
