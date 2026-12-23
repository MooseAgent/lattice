// Package queue holds what waits for something slower than its arrival:
// frames for a TCP connection to the hub, packets for the local stack.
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

// MaxBurst bounds a queue of data in memory. CoDel bounds its wait, and lets
// a burst wait one codelInterval before the first drop: 50 MB at 4 Gbit/s.
// This holds that, or half an interval at 10 Gbit/s. A smaller bound would
// act before CoDel does and cut the tail off every such burst.
const MaxBurst = 64 << 20

type entry[T any] struct {
	item T
	size int
	at   time.Time
}

// FIFO is bounded in bytes. It gives up on its oldest item when full, and on
// items past MaxAge when read.
type FIFO[T any] struct {
	MaxBytes int
	MaxAge   time.Duration
	// Dropped, if set, takes every item the queue gives up on.
	Dropped func(T)

	entries []entry[T]
	head    int
	count   int
	bytes   int
}

func (q *FIFO[T]) Push(item T, size int, at time.Time) {
	for q.count > 0 && q.bytes+size > q.MaxBytes {
		q.drop(q.shift())
	}
	q.grow()
	q.entries[(q.head+q.count)%len(q.entries)] = entry[T]{item, size, at}
	q.count++
	q.bytes += size
}

// PushFront puts an item back at the head.
func (q *FIFO[T]) PushFront(item T, size int, at time.Time) {
	q.grow()
	q.head = (q.head - 1 + len(q.entries)) % len(q.entries)
	q.entries[q.head] = entry[T]{item, size, at}
	q.count++
	q.bytes += size
}

func (q *FIFO[T]) Pop(now time.Time) (T, bool) {
	e, ok := q.pop(now)
	return e.item, ok
}

func (q *FIFO[T]) grow() {
	if q.count < len(q.entries) {
		return
	}
	grown := make([]entry[T], max(16, 2*q.count))
	n := copy(grown, q.entries[q.head:])
	copy(grown[n:], q.entries[:q.head])
	q.entries, q.head = grown, 0
}

func (q *FIFO[T]) shift() entry[T] {
	e := q.entries[q.head]
	q.entries[q.head] = entry[T]{}
	q.head = (q.head + 1) % len(q.entries)
	q.count--
	q.bytes -= e.size
	return e
}

func (q *FIFO[T]) drop(e entry[T]) {
	if q.Dropped != nil {
		q.Dropped(e.item)
	}
}

func (q *FIFO[T]) pop(now time.Time) (entry[T], bool) {
	for q.count > 0 {
		e := q.shift()
		if now.Sub(e.at) <= q.MaxAge {
			return e, true
		}
		q.drop(e)
	}
	return entry[T]{}, false
}

// CoDel is a FIFO under CoDel: when items keep waiting too long it drops
// from the head, at a rising rate, until the senders slow down. The queue
// then stays short at any link rate, without a size tuned for one.
type CoDel[T any] struct {
	FIFO[T]
	firstAbove time.Time
	dropNext   time.Time
	drops      int
	lastDrops  int
	dropping   bool
}

func (c *CoDel[T]) standing(e entry[T], now time.Time) bool {
	if now.Sub(e.at) < codelTarget || c.bytes <= codelFloor {
		c.firstAbove = time.Time{}
		return false
	}
	if c.firstAbove.IsZero() {
		c.firstAbove = now.Add(codelInterval)
		return false
	}
	return !now.Before(c.firstAbove)
}

func (c *CoDel[T]) controlLaw(from time.Time) time.Time {
	return from.Add(time.Duration(float64(codelInterval) / math.Sqrt(float64(c.drops))))
}

// next drops e and pops the one behind it.
func (c *CoDel[T]) next(e entry[T], now time.Time) (entry[T], bool) {
	c.drop(e)
	return c.pop(now)
}

func (c *CoDel[T]) Pop(now time.Time) (item T, ok bool) {
	e, ok := c.pop(now)
	if !ok {
		c.dropping = false
		return item, false
	}
	standing := c.standing(e, now)
	switch {
	case c.dropping && !standing:
		c.dropping = false
	case c.dropping:
		for c.dropping && !now.Before(c.dropNext) {
			c.drops++
			if e, ok = c.next(e, now); !ok {
				c.dropping = false
				return item, false
			}
			if c.standing(e, now) {
				c.dropNext = c.controlLaw(c.dropNext)
			} else {
				c.dropping = false
			}
		}
	case standing:
		if e, ok = c.next(e, now); !ok {
			return item, false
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
	return e.item, true
}
