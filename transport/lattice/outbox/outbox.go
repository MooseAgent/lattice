// Package outbox orders the frames waiting for one hub connection, either
// end: control strictly before data, so no amount of relayed traffic can
// delay or drop the frames that keep the mesh together.
package outbox

import (
	"sync"
	"time"

	"github.com/sagernet/sing-box/transport/lattice/queue"
	"github.com/sagernet/sing-box/transport/lattice/wire"
)

const (
	MaxSignalBytes = 64 << 10
	// room for a burst at several Gbit/s; CoDel keeps the queue far below it
	MaxDataBytes = 8 << 20
	// a relayed packet this late is better lost
	MaxDataAge = time.Second
	// a punch attempt lasts this long; its signal is of use until then
	MaxSignalAge = 5 * time.Second
	// frames written at once: fewer system calls, and a control frame still
	// waits for no more than this
	Batch = 16 << 10
)

// Slot names state of which only the newest frame matters: the netmap, or
// one peer's endpoints.
type Slot struct {
	Type wire.FrameType
	Peer wire.ID
}

type Outbox struct {
	access sync.Mutex
	state  map[Slot][]byte
	// slots with a frame waiting, oldest first
	dirty   []Slot
	signals queue.FIFO
	data    queue.CoDel
	ready   chan struct{}
}

func New() *Outbox {
	return &Outbox{
		state:   make(map[Slot][]byte),
		signals: queue.FIFO{MaxBytes: MaxSignalBytes, MaxAge: MaxSignalAge},
		data:    queue.CoDel{FIFO: queue.FIFO{MaxBytes: MaxDataBytes, MaxAge: MaxDataAge}},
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
	o.signals.Push(queue.Packet{Data: frame, At: now})
	o.access.Unlock()
	o.wake()
}

func (o *Outbox) Data(frame []byte, now time.Time) {
	o.access.Lock()
	o.data.Push(queue.Packet{Data: frame, At: now})
	o.access.Unlock()
	o.wake()
}

// Take appends to buf the frames to write now, about a Batch of them: state,
// then signals, then data.
func (o *Outbox) Take(buf []byte, now time.Time) []byte {
	o.access.Lock()
	defer o.access.Unlock()
	for len(buf) < Batch {
		frame, ok := o.next(now)
		if !ok {
			break
		}
		buf = append(buf, frame...)
	}
	return buf
}

// Return puts back a batch whose write failed. It leaves first among data on
// the next connection, if still fresh then.
func (o *Outbox) Return(batch []byte, taken time.Time) {
	o.access.Lock()
	o.data.PushFront(queue.Packet{Data: batch, At: taken})
	o.access.Unlock()
	o.wake()
}

func (o *Outbox) next(now time.Time) ([]byte, bool) {
	if len(o.dirty) > 0 {
		slot := o.dirty[0]
		o.dirty = o.dirty[1:]
		frame := o.state[slot]
		delete(o.state, slot)
		return frame, true
	}
	if signal, ok := o.signals.Pop(now); ok {
		return signal.Data, true
	}
	return o.data.Pop(now)
}

// Ready fires when a frame may be waiting.
func (o *Outbox) Ready() <-chan struct{} { return o.ready }

func (o *Outbox) wake() {
	select {
	case o.ready <- struct{}{}:
	default:
	}
}
