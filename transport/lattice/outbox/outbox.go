// Package outbox orders the frames waiting for one hub connection, either
// end: control strictly before data, so no amount of relayed traffic can
// delay or drop the frames that keep the mesh together.
package outbox

import (
	"sync"
	"time"

	"github.com/sagernet/sing-box/transport/lattice/wire"
)

const (
	MaxSignals = 32
	MaxData    = 128
	// a relayed packet this late is better lost
	MaxDataAge = time.Second
	// a punch attempt lasts this long; its signal is of use until then
	MaxSignalAge = 5 * time.Second
)

// Slot names state of which only the newest frame matters: the netmap, or
// one peer's endpoints.
type Slot struct {
	Type wire.FrameType
	Peer wire.ID
}

type timed struct {
	frame []byte
	at    time.Time
}

type Outbox struct {
	access sync.Mutex
	state  map[Slot][]byte
	// slots with a frame waiting, oldest first
	dirty   []Slot
	signals fifo
	data    fifo
	ready   chan struct{}
}

func New() *Outbox {
	return &Outbox{
		state:   make(map[Slot][]byte),
		signals: fifo{limit: MaxSignals, maxAge: MaxSignalAge},
		data:    fifo{limit: MaxData, maxAge: MaxDataAge},
		ready:   make(chan struct{}, 1),
	}
}

// State queues a frame that replaces any waiting frame of the same slot.
func (o *Outbox) State(slot Slot, frame []byte) {
	o.access.Lock()
	if _, waiting := o.state[slot]; !waiting {
		o.dirty = append(o.dirty, slot)
	}
	o.state[slot] = frame
	o.access.Unlock()
	o.wake()
}

// Signal queues a frame worth sending only soon and in order. The sender
// retries what gets lost.
func (o *Outbox) Signal(frame []byte, now time.Time) {
	o.access.Lock()
	o.signals.push(timed{frame, now})
	o.access.Unlock()
	o.wake()
}

func (o *Outbox) Data(frame []byte, now time.Time) {
	o.access.Lock()
	o.data.push(timed{frame, now})
	o.access.Unlock()
	o.wake()
}

// Next returns the frame to send now: state, then signals, then data.
func (o *Outbox) Next(now time.Time) ([]byte, bool) {
	o.access.Lock()
	defer o.access.Unlock()
	if len(o.dirty) > 0 {
		slot := o.dirty[0]
		o.dirty = o.dirty[1:]
		frame := o.state[slot]
		delete(o.state, slot)
		return frame, true
	}
	if frame, ok := o.signals.pop(now); ok {
		return frame, true
	}
	return o.data.pop(now)
}

// Ready fires when a frame may be waiting.
func (o *Outbox) Ready() <-chan struct{} { return o.ready }

func (o *Outbox) wake() {
	select {
	case o.ready <- struct{}{}:
	default:
	}
}

// fifo drops its oldest entry when full, and entries past maxAge when read.
type fifo struct {
	limit   int
	maxAge  time.Duration
	entries []timed
}

func (f *fifo) push(entry timed) {
	if len(f.entries) == f.limit {
		f.entries = f.entries[1:]
	}
	f.entries = append(f.entries, entry)
}

func (f *fifo) pop(now time.Time) ([]byte, bool) {
	for len(f.entries) > 0 {
		entry := f.entries[0]
		f.entries = f.entries[1:]
		if now.Sub(entry.at) <= f.maxAge {
			return entry.frame, true
		}
	}
	return nil, false
}
