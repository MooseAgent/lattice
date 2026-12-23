package session

const (
	// Senders seal on several goroutines and each writes its batch whole, so
	// counters arrive out of order by a few batches. 8128 counters are what a
	// 10 Gbit/s path carries in 8 ms.
	windowWords = 128
	// one word less than stored: the newest word is rarely full
	windowSize = (windowWords - 1) * 64
)

// window remembers which of the last windowSize counters were seen, so a
// packet opens once however the network reorders or repeats it. RFC 6479.
type window struct {
	// one past the highest counter seen
	next uint64
	seen [windowWords]uint64
}

func (w *window) fresh(counter uint64) bool {
	if counter >= w.next {
		return true
	}
	if w.next-counter > windowSize {
		return false
	}
	return w.seen[counter/64%windowWords]&(1<<(counter%64)) == 0
}

// mark records a fresh counter and reports whether it is the highest so far.
func (w *window) mark(counter uint64) (newest bool) {
	if newest = counter >= w.next; newest {
		if w.next > 0 {
			last, word := (w.next-1)/64, counter/64
			for i := last + 1; i <= word && i-last <= windowWords; i++ {
				w.seen[i%windowWords] = 0
			}
		}
		w.next = counter + 1
	}
	w.seen[counter/64%windowWords] |= 1 << (counter % 64)
	return newest
}
