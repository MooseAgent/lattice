package punch

import (
	"net/netip"
	"slices"
)

type queued struct {
	peer   uint32
	socket SocketID
	to     netip.AddrPort
	ttl    int
	stage  Stage
}

// two FIFOs: triggered checks jump ahead of paced pings.
type probeQueue struct {
	urgent  []queued
	normal  []queued
	pending map[queued]struct{}
	limit   int
}

func newProbeQueue(limit int) probeQueue {
	return probeQueue{pending: make(map[queued]struct{}), limit: limit}
}

func (q *probeQueue) len() int { return len(q.pending) }

func (q *probeQueue) push(item queued, urgent bool) {
	if _, ok := q.pending[item]; ok || len(q.pending) >= q.limit {
		return
	}
	q.pending[item] = struct{}{}
	if urgent {
		q.urgent = append(q.urgent, item)
	} else {
		q.normal = append(q.normal, item)
	}
}

func (q *probeQueue) pop() (queued, bool) {
	for _, fifo := range []*[]queued{&q.urgent, &q.normal} {
		if len(*fifo) > 0 {
			item := (*fifo)[0]
			*fifo = (*fifo)[1:]
			delete(q.pending, item)
			return item, true
		}
	}
	return queued{}, false
}

func (q *probeQueue) removeFunc(drop func(queued) bool) {
	for _, fifo := range []*[]queued{&q.urgent, &q.normal} {
		*fifo = slices.DeleteFunc(*fifo, func(item queued) bool {
			if drop(item) {
				delete(q.pending, item)
				return true
			}
			return false
		})
	}
}

func (q *probeQueue) removePeer(id uint32) {
	q.removeFunc(func(item queued) bool { return item.peer == id })
}
