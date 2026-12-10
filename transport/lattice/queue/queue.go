// Package queue holds packets waiting for something slower than their
// arrival: a TCP connection to the hub, or the local stack.
package queue

import (
	"math"
	"time"
)

const (
	// CoDel, RFC 8289: a standing queue is one whose packets wait longer than
	// codelTarget for a whole codelInterval. Both are independent of link rate.
	codelTarget   = 5 * time.Millisecond
	codelInterval = 100 * time.Millisecond
	// a backlog this small is no standing queue, however slow the link
	codelFloor = 2 * 1500
)

// Packet is a datagram and when it was queued.
type Packet struct {
	Data []byte
	At   time.Time
}

// FIFO is bounded in bytes. It drops its oldest packet when full, and packets
// past MaxAge when read.
type FIFO struct {
	MaxBytes int
	MaxAge   time.Duration

	entries []Packet
	head    int
	count   int
	bytes   int
}

func (q *FIFO) Push(entry Packet) {
	for q.count > 0 && q.bytes+len(entry.Data) > q.MaxBytes {
		q.shift()
	}
	q.grow()
	q.entries[(q.head+q.count)%len(q.entries)] = entry
	q.count++
	q.bytes += len(entry.Data)
}

func (q *FIFO) grow() {
	if q.count < len(q.entries) {
		return
	}
	grown := make([]Packet, max(16, 2*q.count))
	n := copy(grown, q.entries[q.head:])
	copy(grown[n:], q.entries[:q.head])
	q.entries, q.head = grown, 0
}

// PushFront puts a packet back at the head.
func (q *FIFO) PushFront(entry Packet) {
	q.grow()
	q.head = (q.head - 1 + len(q.entries)) % len(q.entries)
	q.entries[q.head] = entry
	q.count++
	q.bytes += len(entry.Data)
}

func (q *FIFO) shift() Packet {
	entry := q.entries[q.head]
	q.entries[q.head] = Packet{}
	q.head = (q.head + 1) % len(q.entries)
	q.count--
	q.bytes -= len(entry.Data)
	return entry
}

func (q *FIFO) Pop(now time.Time) (Packet, bool) {
	for q.count > 0 {
		if entry := q.shift(); now.Sub(entry.At) <= q.MaxAge {
			return entry, true
		}
	}
	return Packet{}, false
}

// CoDel is a FIFO under CoDel: when packets keep waiting too long it drops
// from the head, at a rising rate, until the senders slow down. The queue
// then stays short at any link rate, without a size tuned for one.
type CoDel struct {
	FIFO
	firstAbove time.Time
	dropNext   time.Time
	drops      int
	lastDrops  int
	dropping   bool
}

func (c *CoDel) standing(entry Packet, now time.Time) bool {
	if now.Sub(entry.At) < codelTarget || c.bytes <= codelFloor {
		c.firstAbove = time.Time{}
		return false
	}
	if c.firstAbove.IsZero() {
		c.firstAbove = now.Add(codelInterval)
		return false
	}
	return !now.Before(c.firstAbove)
}

func (c *CoDel) controlLaw(from time.Time) time.Time {
	return from.Add(time.Duration(float64(codelInterval) / math.Sqrt(float64(c.drops))))
}

func (c *CoDel) Pop(now time.Time) ([]byte, bool) {
	entry, ok := c.FIFO.Pop(now)
	if !ok {
		c.dropping = false
		return nil, false
	}
	standing := c.standing(entry, now)
	switch {
	case c.dropping && !standing:
		c.dropping = false
	case c.dropping:
		for c.dropping && !now.Before(c.dropNext) {
			c.drops++
			if entry, ok = c.FIFO.Pop(now); !ok {
				c.dropping = false
				return nil, false
			}
			if c.standing(entry, now) {
				c.dropNext = c.controlLaw(c.dropNext)
			} else {
				c.dropping = false
			}
		}
	case standing:
		if entry, ok = c.FIFO.Pop(now); !ok {
			return nil, false
		}
		c.dropping = true
		// resume the drop rate of a recent episode
		if recent := c.drops - c.lastDrops; recent > 1 && now.Sub(c.dropNext) < 16*codelInterval {
			c.drops = recent
		} else {
			c.drops = 1
		}
		c.dropNext = c.controlLaw(now)
		c.lastDrops = c.drops
	}
	return entry.Data, true
}
