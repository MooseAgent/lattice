package node

import (
	"sync/atomic"
	"time"
)

type stamp struct{ nanos atomic.Int64 }

func (s *stamp) set(t time.Time) { s.nanos.Store(t.UnixNano()) }

func (s *stamp) since(now time.Time) time.Duration {
	return now.Sub(time.Unix(0, s.nanos.Load()))
}

// true at most once per interval
func (s *stamp) due(now time.Time, interval time.Duration) bool {
	last := s.nanos.Load()
	return now.UnixNano()-last >= int64(interval) && s.nanos.CompareAndSwap(last, now.UnixNano())
}

// debt: sent, nothing heard since.
type debt struct{ since atomic.Int64 }

func (d *debt) owe(now time.Time) { d.since.CompareAndSwap(0, now.UnixNano()) }

func (d *debt) settle() { d.since.Store(0) }

// id tells one debt from the next; zero means none
func (d *debt) age(now time.Time) (age time.Duration, id int64) {
	if id = d.since.Load(); id == 0 {
		return 0, 0
	}
	return now.Sub(time.Unix(0, id)), id
}
