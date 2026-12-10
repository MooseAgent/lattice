package node

import (
	"math"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
	"github.com/sagernet/sing-box/transport/lattice/punch"
	"github.com/sagernet/sing-box/transport/lattice/wire"
)

const (
	tunnelIdle = time.Minute
	// smallest QUIC packet whose datagram holds a 1280 byte IP packet, the
	// default mesh MTU. needs a path MTU of 1348 (IPv4) or 1368 (IPv6);
	// discovery raises it from there.
	directPacket = 1320
)

// tunnel: QUIC connection on a direct path.
type tunnel struct {
	conn     *quic.Conn
	dialer   wire.ID
	socket   punch.SocketID
	addr     netip.AddrPort
	received atomic.Uint64
}

func (t *tunnel) alive() bool { return t.conn.Context().Err() == nil }

func (t *tunnel) close() { t.conn.CloseWithError(0, "") }

func (t *tunnel) on(path punch.Path) bool {
	return t.socket == path.Socket && t.addr == path.Addr
}

// redial or new address: newer news. else lower ID's dial wins, so both ends agree.
func (t *tunnel) replaces(old *tunnel) bool {
	if old == nil || !old.alive() || t.dialer == old.dialer || t.addr != old.addr {
		return true
	}
	return t.dialer.Compare(old.dialer) < 0
}

// progress reports whether packets arrived since the last call.
func (t *tunnel) progress(stats quic.ConnectionStats) bool {
	return t.received.Swap(stats.PacketsReceived) != stats.PacketsReceived
}

func quicConfig() *quic.Config {
	return &quic.Config{
		EnableDatagrams:      true,
		Allow0RTT:            true,
		MaxIdleTimeout:       tunnelIdle,
		HandshakeIdleTimeout: dialTimeout / 2,
		InitialPacketSize:    directPacket,
	}
}

// passthrough: no congestion control. inner flows pace themselves, as on any link.
type passthrough struct{}

var _ congestion.CongestionControl = passthrough{}

func (passthrough) SetRTTStatsProvider(congestion.RTTStatsProvider)  {}
func (passthrough) TimeUntilSend(congestion.ByteCount) monotime.Time { return 0 }
func (passthrough) HasPacingBudget(monotime.Time) bool               { return true }
func (passthrough) CanSend(congestion.ByteCount) bool                { return true }
func (passthrough) MaybeExitSlowStart()                              {}
func (passthrough) OnRetransmissionTimeout(bool)                     {}
func (passthrough) SetMaxDatagramSize(congestion.ByteCount)          {}
func (passthrough) InSlowStart() bool                                { return false }
func (passthrough) InRecovery() bool                                 { return false }
func (passthrough) GetCongestionWindow() congestion.ByteCount        { return math.MaxInt32 }

func (passthrough) OnPacketSent(monotime.Time, congestion.ByteCount, congestion.PacketNumber, congestion.ByteCount, bool) {
}

func (passthrough) OnPacketAcked(congestion.PacketNumber, congestion.ByteCount, congestion.ByteCount, monotime.Time) {
}

func (passthrough) OnCongestionEvent(congestion.PacketNumber, congestion.ByteCount, congestion.ByteCount) {
}
