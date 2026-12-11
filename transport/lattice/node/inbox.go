package node

import (
	"sync"
	"time"

	"github.com/sagernet/sing-box/transport/lattice/queue"
	"github.com/sagernet/sing/common/buf"
)

const (
	maxInboxBytes = 8 << 20
	maxInboxAge   = time.Second
	inboxBatch    = 64
)

// inbox holds packets accepted for the local stack. The readers that fill it
// never wait for the stack: a tunnel left unread drops packets at the tail,
// and a hub link left unread delays control frames. The stack may be slow, so
// the wait happens here, where CoDel decides what to drop.
type inbox struct {
	access  sync.Mutex
	packets queue.CoDel[*buf.Buffer]
	ready   chan struct{}
}

func newInbox() *inbox {
	return &inbox{
		packets: queue.CoDel[*buf.Buffer]{FIFO: queue.FIFO[*buf.Buffer]{
			MaxBytes: maxInboxBytes, MaxAge: maxInboxAge, Dropped: (*buf.Buffer).Release,
		}},
		ready: make(chan struct{}, 1),
	}
}

func (i *inbox) push(packet *buf.Buffer, now time.Time) {
	i.access.Lock()
	i.packets.Push(packet, packet.Len(), now)
	i.access.Unlock()
	select {
	case i.ready <- struct{}{}:
	default:
	}
}

func (i *inbox) take(batch []*buf.Buffer, now time.Time) []*buf.Buffer {
	i.access.Lock()
	defer i.access.Unlock()
	for len(batch) < inboxBatch {
		packet, ok := i.packets.Pop(now)
		if !ok {
			break
		}
		batch = append(batch, packet)
	}
	return batch
}

func (n *Node) deliverLoop() {
	var batch []*buf.Buffer
	for {
		if batch = n.inbox.take(batch[:0], time.Now()); len(batch) == 0 {
			select {
			case <-n.inbox.ready:
				continue
			case <-n.ctx.Done():
				return
			}
		}
		n.handler.DeliverPackets(batch)
	}
}
