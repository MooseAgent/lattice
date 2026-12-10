package node

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestInboxHandsOverBatchesInOrder(t *testing.T) {
	now := time.Now()
	in := newInbox()
	for i := range inboxBatch + 3 {
		in.push([]byte{byte(i)}, now)
	}
	first := in.take(nil, now)
	require.Len(t, first, inboxBatch)
	rest := in.take(first[:0], now)
	require.Len(t, rest, 3)
	require.Equal(t, byte(inboxBatch), rest[0][0])
	require.Empty(t, in.take(nil, now))
}

func TestInboxDropsWhatWaitedTooLong(t *testing.T) {
	now := time.Now()
	in := newInbox()
	in.push([]byte{1}, now.Add(-2*maxInboxAge))
	in.push([]byte{2}, now)
	require.Equal(t, [][]byte{{2}}, in.take(nil, now))
}
