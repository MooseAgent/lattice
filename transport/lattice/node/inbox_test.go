package node

import (
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"

	"github.com/stretchr/testify/require"
)

func TestInboxHandsOverBatchesInOrder(t *testing.T) {
	now := time.Now()
	in := newInbox()
	var read []*buf.Buffer
	for i := range inboxBatch + 3 {
		read = append(read, buf.As([]byte{byte(i)}))
	}
	in.push(read, now)
	first := in.take(nil, now)
	require.Len(t, first, inboxBatch)
	rest := in.take(first[:0], now)
	require.Len(t, rest, 3)
	require.Equal(t, byte(inboxBatch), rest[0].Byte(0))
	require.Empty(t, in.take(nil, now))
}

func TestInboxDropsWhatWaitedTooLong(t *testing.T) {
	now := time.Now()
	in := newInbox()
	in.push([]*buf.Buffer{buf.As([]byte{1})}, now.Add(-2*maxInboxAge))
	in.push([]*buf.Buffer{buf.As([]byte{2})}, now)
	fresh := in.take(nil, now)
	require.Len(t, fresh, 1)
	require.Equal(t, []byte{2}, fresh[0].Bytes())
}
