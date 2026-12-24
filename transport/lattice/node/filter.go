package node

import (
	"sync"
	"time"

	"github.com/sagernet/sing-box/transport/lattice/wire"
	"github.com/sagernet/sing/common/buf"
)

const (
	flowTimeoutTCP   = 10 * time.Minute
	flowTimeoutOther = 2 * time.Minute
	// as many as Linux tracks by default; about 40 MB when full
	maxFlows = 1 << 18
)

// verdict is what was decided for a flow, kept for the rest of its batch:
// under load a batch is one flow or two, and each is looked up once.
type verdict struct {
	flow flowKey
	// names the batch
	now time.Time
	// outbound: where the flow goes, nil if nowhere. inbound: who sent it.
	peer *peer
	ok   bool
}

// intake: what one reader accepts for the local stack. It gathers the
// packets of one read, and they go to the inbox together.
type intake struct {
	judged  verdict
	packets []*buf.Buffer
}

type flow struct {
	peer wire.ID
	seen time.Time
}

// conntrack: a flow opened by one side lets the same peer's replies through.
type flowTable struct {
	access sync.Mutex
	flows  map[flowKey]flow
}

func newFlowTable() *flowTable {
	return &flowTable{flows: make(map[flowKey]flow)}
}

func flowTimeout(proto uint8) time.Duration {
	if proto == protoTCP {
		return flowTimeoutTCP
	}
	return flowTimeoutOther
}

func (t *flowTable) open(k flowKey, peer wire.ID, now time.Time) {
	t.access.Lock()
	defer t.access.Unlock()
	// full: the next sweep makes room. Sweeping here would cost every packet
	// of a new flow a pass over the table.
	if _, ok := t.flows[k]; !ok && len(t.flows) >= maxFlows {
		return
	}
	t.flows[k] = flow{peer: peer, seen: now}
}

func (t *flowTable) replyTo(k flowKey, peer wire.ID, now time.Time) bool {
	t.access.Lock()
	defer t.access.Unlock()
	opened, ok := t.flows[k.reverse()]
	if !ok || opened.peer != peer || now.Sub(opened.seen) > flowTimeout(k.proto) {
		return false
	}
	t.flows[k.reverse()] = flow{peer: peer, seen: now}
	return true
}

func (t *flowTable) sweep(now time.Time) {
	t.access.Lock()
	defer t.access.Unlock()
	for k, f := range t.flows {
		if now.Sub(f.seen) > flowTimeout(k.proto) {
			delete(t.flows, k)
		}
	}
}
