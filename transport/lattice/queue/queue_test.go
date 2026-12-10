package queue

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const (
	testBytes = 8 << 20
	testAge   = time.Second
)

func TestFullQueuesDropTheOldest(t *testing.T) {
	q := FIFO{MaxBytes: 3, MaxAge: time.Hour}
	now := time.Now()
	for i := range 5 {
		q.Push(Packet{[]byte{byte(i)}, now})
	}
	for want := 2; want < 5; want++ {
		entry, ok := q.Pop(now)
		require.True(t, ok)
		require.Equal(t, []byte{byte(want)}, entry.Data)
	}
	_, ok := q.Pop(now)
	require.False(t, ok)
}

// link feeds a CoDel queue at one rate and drains it at another, in simulated
// time, and reports what the queue did in the last second.
func link(backlog, arrive, depart int, d time.Duration) (delivered int, worstWait time.Duration, dropped int) {
	c := CoDel{FIFO: FIFO{MaxBytes: testBytes, MaxAge: testAge}}
	packet := make([]byte, 1300)
	start := time.Now()
	sent := 0
	for range backlog {
		c.Push(Packet{packet, start})
	}
	for tick := time.Duration(0); tick < d; tick += time.Millisecond {
		now := start.Add(tick)
		lastSecond := tick >= d-time.Second
		for range arrive / 1000 {
			c.Push(Packet{packet, now})
			sent++
		}
		for range depart / 1000 {
			if c.count == 0 {
				break
			}
			// the oldest waiting: no younger packet waited longer
			waited, before := now.Sub(c.entries[c.head].At), c.count
			_, ok := c.Pop(now)
			if lastSecond {
				dropped += before - c.count - 1
				if ok {
					delivered++
					worstWait = max(worstWait, waited)
				}
			}
		}
	}
	return delivered, worstWait, dropped
}

func TestCoDelLeavesAnUncongestedLinkAlone(t *testing.T) {
	delivered, wait, dropped := link(0, 80_000, 100_000, 3*time.Second)
	require.Equal(t, 80_000, delivered)
	require.Zero(t, dropped)
	require.Less(t, wait, codelTarget)
}

// a burst left a backlog and the load now equals the link rate: without
// drops that backlog, and its delay, would stay for ever.
func TestCoDelDrainsAStandingQueue(t *testing.T) {
	for _, rate := range []int{1_000, 100_000} {
		delivered, wait, _ := link(rate/2, rate, rate, 15*time.Second)
		require.Equal(t, rate, delivered, "the link stays fully used")
		require.Less(t, wait, 4*codelTarget, "at %d packets/s", rate)
	}
}

// senders that never slow down are beyond CoDel; the age limit bounds the wait.
func TestOverloadWaitsNoLongerThanTheAgeLimit(t *testing.T) {
	delivered, wait, dropped := link(0, 2_000, 1_000, 20*time.Second)
	require.Equal(t, 1_000, delivered)
	require.NotZero(t, dropped)
	require.Less(t, wait, testAge+10*time.Millisecond)
}

// two packets waiting on a slow link take longer than the target to leave,
// and are still no standing queue.
func TestCoDelSparesASlowLink(t *testing.T) {
	c := CoDel{FIFO: FIFO{MaxBytes: testBytes, MaxAge: testAge}}
	packet := make([]byte, 1300)
	now := time.Now()
	c.Push(Packet{packet, now})
	for range 500 {
		c.Push(Packet{packet, now})
		now = now.Add(12 * time.Millisecond)
		_, ok := c.Pop(now)
		require.True(t, ok)
	}
	require.Equal(t, 1, c.count)
}
