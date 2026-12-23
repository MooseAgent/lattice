// Package outbox orders the frames waiting for one hub connection, either
// end: control strictly before data, so no amount of relayed traffic can
// delay or drop the frames that keep the mesh together.
package outbox

import (
	"sync"
	"time"

	"github.com/sagernet/sing-box/transport/lattice/queue"
	"github.com/sagernet/sing-box/transport/lattice/wire"
	"github.com/sagernet/sing/common/buf"
)

const (
	MaxSignalBytes = 64 << 10
	MaxDataBytes   = queue.MaxBurst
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

// Signals and data pass through at a high rate, so their frames are pooled
// buffers: the outbox takes them over and releases each once it is written
// or given up. State frames are few and plain.
type Outbox struct {
	access sync.Mutex
	state  map[Slot][]byte
	// slots with a frame waiting, oldest first
	dirty   []Slot
	signals queue.FIFO[*buf.Buffer]
	data    queue.CoDel[*buf.Buffer]
	ready   chan struct{}
}

func New() *Outbox {
	release := (*buf.Buffer).Release
	return &Outbox{
		state:   make(map[Slot][]byte),
		signals: queue.FIFO[*buf.Buffer]{MaxBytes: MaxSignalBytes, MaxAge: MaxSignalAge, Dropped: release},
		data: queue.CoDel[*buf.Buffer]{FIFO: queue.FIFO[*buf.Buffer]{
			MaxBytes: MaxDataBytes, MaxAge: MaxDataAge, Dropped: release,
		}},
		ready: make(chan struct{}, 1),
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
func (o *Outbox) Signal(frame *buf.Buffer, now time.Time) {
	o.access.Lock()
	o.signals.Push(frame, frame.Len(), now)
	o.access.Unlock()
	o.wake()
}

func (o *Outbox) Data(frame *buf.Buffer, now time.Time) {
	o.access.Lock()
	o.data.Push(frame, frame.Len(), now)
	o.access.Unlock()
	o.wake()
}

// Take appends to buf the frames to write now, about a Batch of them: state,
// then signals, then data.
func (o *Outbox) Take(batch []byte, now time.Time) []byte {
	o.access.Lock()
	defer o.access.Unlock()
	for len(batch) < Batch {
		frame, pooled, ok := o.next(now)
		if !ok {
			break
		}
		batch = append(batch, frame...)
		pooled.Release()
	}
	return batch
}

// next: the frame to write now, and the pooled buffer it lies in, if any.
func (o *Outbox) next(now time.Time) ([]byte, *buf.Buffer, bool) {
	if len(o.dirty) > 0 {
		slot := o.dirty[0]
		o.dirty = o.dirty[1:]
		frame := o.state[slot]
		delete(o.state, slot)
		return frame, nil, true
	}
	pooled, ok := o.signals.Pop(now)
	if !ok {
		pooled, ok = o.data.Pop(now)
	}
	if !ok {
		return nil, nil, false
	}
	return pooled.Bytes(), pooled, true
}

// Return puts back a batch whose write failed. It leaves first among data on
// the next connection, if still fresh then.
func (o *Outbox) Return(batch []byte, taken time.Time) {
	o.access.Lock()
	o.data.PushFront(buf.As(batch), len(batch), taken)
	o.access.Unlock()
	o.wake()
}

// Ready fires when a frame may be waiting.
func (o *Outbox) Ready() <-chan struct{} { return o.ready }

func (o *Outbox) wake() {
	select {
	case o.ready <- struct{}{}:
	default:
	}
}
