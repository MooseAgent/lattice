package outbox

import (
	"testing"
	"time"

	"github.com/sagernet/sing-box/transport/lattice/wire"

	"github.com/stretchr/testify/require"
)

func drain(o *Outbox, now time.Time) (frames []string) {
	for {
		frame, ok := o.next(now)
		if !ok {
			return frames
		}
		frames = append(frames, string(frame))
	}
}

func TestControlLeavesBeforeData(t *testing.T) {
	o, now := New(), time.Now()
	o.Data([]byte("data 1"), now)
	o.Signal([]byte("signal 1"), now)
	o.Data([]byte("data 2"), now)
	o.State(Slot{Type: wire.FrameNetmap}, []byte("netmap"))
	o.Signal([]byte("signal 2"), now)
	require.Equal(t, []string{"netmap", "signal 1", "signal 2", "data 1", "data 2"}, drain(o, now))
}

func TestNewestStateWinsAndKeepsItsPlace(t *testing.T) {
	o, now := New(), time.Now()
	a, b := Slot{wire.FrameEndpoints, wire.ID{1}}, Slot{wire.FrameEndpoints, wire.ID{2}}
	o.State(a, []byte("a old"))
	o.State(b, []byte("b"))
	o.State(a, []byte("a new"))
	require.Equal(t, []string{"a new", "b"}, drain(o, now))
	o.State(a, []byte("a again"))
	require.Equal(t, []string{"a again"}, drain(o, now))
}

func TestDataFloodCannotDisplaceControl(t *testing.T) {
	o, now := New(), time.Now()
	o.State(Slot{Type: wire.FrameNetmap}, []byte("netmap"))
	o.Signal([]byte("signal"), now)
	packet := make([]byte, 1300)
	for range 2 * MaxDataBytes / len(packet) {
		o.Data(packet, now)
	}
	frames := drain(o, now)
	require.Equal(t, []string{"netmap", "signal"}, frames[:2])
	require.Equal(t, MaxDataBytes/len(packet), len(frames)-2)
}

func TestStaleFramesAreSkippedStateIsNot(t *testing.T) {
	o, now := New(), time.Now()
	o.State(Slot{Type: wire.FrameNetmap}, []byte("netmap"))
	o.Signal([]byte("signal"), now)
	o.Data([]byte("old data"), now)
	later := now.Add(MaxDataAge + time.Millisecond)
	o.Data([]byte("fresh data"), later)
	require.Equal(t, []string{"netmap", "signal", "fresh data"}, drain(o, later))

	o.Signal([]byte("old signal"), now)
	require.Empty(t, drain(o, now.Add(MaxSignalAge+time.Millisecond)))
}

func TestTakeBatchesInPriorityOrder(t *testing.T) {
	o, now := New(), time.Now()
	packet := make([]byte, 1000)
	for range 100 {
		o.Data(packet, now)
	}
	o.State(Slot{Type: wire.FrameNetmap}, []byte("netmap"))
	batch := o.Take(nil, now)
	require.Equal(t, "netmap", string(batch[:6]))
	require.GreaterOrEqual(t, len(batch), Batch)
	require.Less(t, len(batch), Batch+len(packet))
	rest := 0
	for len(batch) > 0 {
		rest += len(batch)
		batch = o.Take(batch[:0], now)
	}
	require.Equal(t, 6+100*len(packet), rest)
}

func TestReadyFiresOncePerBurst(t *testing.T) {
	o, now := New(), time.Now()
	o.Data([]byte("1"), now)
	o.Data([]byte("2"), now)
	<-o.Ready()
	select {
	case <-o.Ready():
		t.Fatal("second wake for one burst")
	default:
	}
	require.Len(t, drain(o, now), 2)
}
