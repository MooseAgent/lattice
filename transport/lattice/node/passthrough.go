package node

import (
	"math"

	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
)

// passthrough never holds a packet back. The tunnel carries IP packets whose
// flows control their own rate, as on any other link; a second controller
// below them only adds delay and drops under loss.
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
