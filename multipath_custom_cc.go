package quic

import (
	"time"

	"github.com/qoke/mp-quic-go/internal/congestion"
	"github.com/qoke/mp-quic-go/internal/monotime"
	"github.com/qoke/mp-quic-go/internal/protocol"
	"github.com/qoke/mp-quic-go/internal/utils"
)

// CCRTTStats is a read-only view of one path's current RTT estimates.
// It must only be queried from the controller's callbacks.
type CCRTTStats interface {
	MinRTT() time.Duration
	LatestRTT() time.Duration
	SmoothedRTT() time.Duration
	MeanDeviation() time.Duration
	MaxAckDelay() time.Duration
	PTO(includeMaxAckDelay bool) time.Duration
}

// CCPacket identifies a packet in the application packet number space of a single path.
type CCPacket struct {
	Number int64
	Bytes  int64
}

// MultipathCC controls one path after multipath negotiation. Flight sizes are
// byte counts before the event. TimeUntilSend returns zero when not paced.
// OnCongestionEventEx receives ascending, borrowed slices, valid only for the
// duration of the call. A timeout can produce losses without any ACKs.
type MultipathCC interface {
	TimeUntilSend(bytesInFlight int64) time.Time
	HasPacingBudget(now time.Time) bool
	OnPacketSent(sent time.Time, bytesInFlight, number, size int64, ackEliciting bool)
	CanSend(bytesInFlight int64) bool
	MaybeExitSlowStart()
	OnCongestionEventEx(priorInFlight int64, at time.Time, acked, lost []CCPacket)
	OnPersistentCongestion()
	OnRetransmissionTimeout(packetsRetransmitted bool)
	SetMaxDatagramSize(size int64)
	InSlowStart() bool
	InRecovery() bool
	GetCongestionWindow() int64
}

type pathCCAdapter struct {
	MultipathCC
	acked, lost []CCPacket
	first, last protocol.PacketNumber
	// Bound the new controller during handshake loss recovery and ECN recovery.
	limit, mtu protocol.ByteCount
	cutback    protocol.PacketNumber
	persistent bool
}

var _ congestion.StateImporter = (*pathCCAdapter)(nil)

func newMultipathCCFactory(f func(uint64, int64, CCRTTStats) MultipathCC) func(protocol.PathID, *utils.RTTStats, protocol.ByteCount) congestion.SendAlgorithmWithDebugInfos {
	return func(id protocol.PathID, rtt *utils.RTTStats, mtu protocol.ByteCount) congestion.SendAlgorithmWithDebugInfos {
		cc := f(uint64(id), int64(mtu), rtt)
		if cc == nil {
			panic("quic: MultipathCCFactory returned nil")
		}
		return &pathCCAdapter{
			MultipathCC: cc, mtu: mtu,
			first: protocol.InvalidPacketNumber, last: protocol.InvalidPacketNumber,
			cutback: protocol.InvalidPacketNumber,
		}
	}
}

func (c *pathCCAdapter) TakeOverState(s congestion.State) {
	// Handshake packet numbers are not comparable to application packet
	// numbers. Keep the prior window until a new application packet is ACKed.
	if s.LargestSentAtLastCutback != protocol.InvalidPacketNumber {
		c.limit = s.CongestionWindow
	}
}

func (c *pathCCAdapter) CanSend(inFlight protocol.ByteCount) bool {
	return (c.limit == 0 || inFlight < c.limit) && c.MultipathCC.CanSend(int64(inFlight))
}

func (c *pathCCAdapter) GetCongestionWindow() protocol.ByteCount {
	w := protocol.ByteCount(c.MultipathCC.GetCongestionWindow())
	if c.limit != 0 {
		return min(w, c.limit)
	}
	return w
}

func (c *pathCCAdapter) InRecovery() bool {
	return c.limit != 0 || c.MultipathCC.InRecovery()
}

func (c *pathCCAdapter) SetMaxDatagramSize(size protocol.ByteCount) {
	c.mtu = size
	c.MultipathCC.SetMaxDatagramSize(int64(size))
}

func (c *pathCCAdapter) TimeUntilSend(inFlight protocol.ByteCount) monotime.Time {
	return monotime.FromTime(c.MultipathCC.TimeUntilSend(int64(inFlight)))
}

func (c *pathCCAdapter) HasPacingBudget(now monotime.Time) bool {
	return c.MultipathCC.HasPacingBudget(now.ToTime())
}

func (c *pathCCAdapter) OnPacketSent(at monotime.Time, inFlight protocol.ByteCount, pn protocol.PacketNumber, size protocol.ByteCount, eliciting bool) {
	if c.first == protocol.InvalidPacketNumber {
		c.first = pn
	}
	c.last = pn
	if eliciting {
		// The send handler has already accounted for this packet.
		inFlight -= size
	}
	c.MultipathCC.OnPacketSent(at.ToTime(), int64(inFlight), int64(pn), int64(size), eliciting)
}

func (c *pathCCAdapter) OnPacketAcked(pn protocol.PacketNumber, size, _ protocol.ByteCount, _ monotime.Time) {
	if c.first == protocol.InvalidPacketNumber || pn < c.first {
		return // packet sent before takeover
	}
	if pn > c.cutback {
		c.limit = 0
	}
	c.acked = append(c.acked, CCPacket{int64(pn), int64(size)})
}

func (c *pathCCAdapter) OnCongestionEvent(pn protocol.PacketNumber, size, _ protocol.ByteCount) {
	if size == 0 {
		// ECN-CE isn't a lost packet. Reduce once per recovery epoch without
		// reporting the same packet as both lost and acknowledged.
		if pn > c.cutback {
			c.limit = max(2*c.mtu, c.GetCongestionWindow()*7/10)
			c.cutback = c.last
		}
		return
	}
	if c.first != protocol.InvalidPacketNumber && pn >= c.first {
		c.lost = append(c.lost, CCPacket{int64(pn), int64(size)})
	}
}

func (c *pathCCAdapter) OnPersistentCongestion() { c.persistent = true }

func (c *pathCCAdapter) FlushCongestionEvent(prior protocol.ByteCount, at monotime.Time) {
	if len(c.acked)+len(c.lost) != 0 {
		c.OnCongestionEventEx(int64(prior), at.ToTime(), c.acked, c.lost)
		c.acked, c.lost = c.acked[:0], c.lost[:0]
	}
	if c.persistent {
		c.persistent = false
		c.MultipathCC.OnPersistentCongestion()
	}
}
