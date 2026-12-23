// Package session protects the IP packets two nodes exchange on a direct
// path. One handshake yields one session. The handshake's exporter gives it
// two indexes, which name it on the wire, and one key for each direction.
//
// packet: kind | index[4] | counter[8] | sealed IP packet | tag[16]
//
// A packet is sealed with XAES-256-GCM under the 24-byte nonce
//
//	range[12] | index[4] | counter[8]
//
// where range is counter >> rangeBits. The packet carries the second half,
// which is the deterministic IV of NIST SP 800-38D: a field for the context
// and a counter. The first half selects the AES-256-GCM key, so a session
// changes keys every 2^rangeBits packets without a message, and keeps the
// key of a range for all its packets. The whole header is authenticated.
package session

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"runtime"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/transport/lattice/xaes"

	"golang.org/x/sys/cpu"
)

const (
	// first byte of a packet. top two bits clear: QUIC v1 never accepts it.
	Kind     = 0x02
	Header   = 1 + 4 + 8
	Tag      = 16
	Overhead = Header + Tag

	// A derived key seals 2^13 packets. Fewer per key is safer, and a range no
	// shorter than the replay window lets a receiver do with two keys.
	rangeBits = 13

	indexLabel = "lattice data index"
	keyLabel   = "lattice data key"
)

// a packet inside the window is in the newest range or the one before
const _ = uint(1<<rangeBits - windowSize)

var (
	errShort  = errors.New("packet too short")
	errReplay = errors.New("packet replayed or too old")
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
	// the dialer's key to seal with, then the acceptor's
	both, err := export(keyLabel, nil, 2*xaes.KeySize)
	if err != nil {
		return nil, err
	}
	s := &Session{
		local:  binary.BigEndian.Uint32(indexes),
		remote: binary.BigEndian.Uint32(indexes[4:]),
		out:    sender{keys: keys{xaes.New([xaes.KeySize]byte(both))}},
		in:     receiver{keys: keys{xaes.New([xaes.KeySize]byte(both[xaes.KeySize:]))}},
	}
	if !dialer {
		s.local, s.remote = s.remote, s.local
		s.out.keys, s.in.keys = s.in.keys, s.out.keys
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
func (s *Session) Seal(datagram []byte) {
	counter := s.out.counter.Add(1) - 1
	head, packet := datagram[:Header], datagram[Header:len(datagram)-Tag]
	head[0] = Kind
	binary.BigEndian.PutUint32(head[1:], s.remote)
	binary.BigEndian.PutUint64(head[5:], counter)
	s.out.key(counter>>rangeBits).Seal(packet[:0], head[1:], packet, head)
}

// Open decrypts a datagram in place and returns the IP packet within it.
// newest: no packet opened before was sent later, so where this one came
// from is where the peer is.
func (s *Session) Open(datagram []byte) (packet []byte, newest bool, err error) {
	if len(datagram) < Overhead {
		return nil, false, errShort
	}
	counter := binary.BigEndian.Uint64(datagram[5:])
	key, err := s.in.key(counter)
	if err != nil {
		return nil, false, err
	}
	head, sealed := datagram[:Header], datagram[Header:]
	packet, err = key.aead.Open(sealed[:0], head[1:], sealed, head)
	if err != nil {
		return nil, false, err
	}
	newest, err = s.in.accept(counter, key)
	return packet, newest, err
}

// keys holds one direction's XAES-256-GCM key.
type keys struct{ main *xaes.Key }

type ranged struct {
	number uint64
	aead   cipher.AEAD
}

func (k keys) derive(number uint64) *ranged {
	var context [xaes.NonceSize / 2]byte
	binary.BigEndian.PutUint64(context[4:], number)
	return &ranged{number: number, aead: k.main.Derive(context)}
}

type sender struct {
	keys
	counter atomic.Uint64
	current atomic.Pointer[ranged]
}

// current only moves forward: a packet numbered before a range's end and
// sealed after it derives its key for itself.
func (s *sender) key(number uint64) cipher.AEAD {
	current := s.current.Load()
	if current != nil && current.number == number {
		return current.aead
	}
	derived := s.derive(number)
	if current == nil || number > current.number {
		s.current.Store(derived)
	}
	return derived.aead
}

type receiver struct {
	keys
	access sync.Mutex
	window window
	// the ranges the window spans
	ranges [2]*ranged
}

// key refuses packets the window would, before any work is spent on them.
// It keeps nothing: only a packet that opens changes the receiver.
func (r *receiver) key(counter uint64) (*ranged, error) {
	number := counter >> rangeBits
	r.access.Lock()
	fresh, kept := r.window.fresh(counter), r.ranges[number%uint64(len(r.ranges))]
	r.access.Unlock()
	if !fresh {
		return nil, errReplay
	}
	if kept != nil && kept.number == number {
		return kept, nil
	}
	return r.derive(number), nil
}

func (r *receiver) accept(counter uint64, key *ranged) (newest bool, err error) {
	r.access.Lock()
	defer r.access.Unlock()
	if !r.window.fresh(counter) {
		return false, errReplay
	}
	r.ranges[key.number%uint64(len(r.ranges))] = key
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
