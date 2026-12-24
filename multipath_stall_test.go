package quic

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/qoke/mp-quic-go/internal/ackhandler"
	"github.com/qoke/mp-quic-go/internal/monotime"
	"github.com/qoke/mp-quic-go/internal/protocol"
	"github.com/qoke/mp-quic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

func sendStallTestStream(tc *mpPathTestConn, h *countingFrameHandler) protocol.PacketNumber {
	f := &wire.StreamFrame{StreamID: 4, Data: []byte("data")}
	return tc.sendTestPacket(0, nil, []ackhandler.StreamFrame{{Frame: f, Handler: h}}).PacketNumber
}

func ackStallTestPacket(t *testing.T, c *Conn, pn protocol.PacketNumber) {
	t.Helper()
	c.lastPacketReceivedTime = monotime.Now()
	ack := &wire.AckFrame{HasPathID: true, PathID: 0, AckRanges: ackRangesFor([]protocol.PacketNumber{pn})}
	require.NoError(t, handleTestFrame(t, c, ack, protocol.Encryption1RTT))
}

func TestMultipathStreamStallProbeRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tc := newMPCopiesTestConn(t)
		c := tc.conn
		c.mp.streamStallTimeout = 600 * time.Millisecond
		c.mp.setPeerStatus(1, peerPathStatus{backup: true})
		path := c.mp.paths[0]
		h := &countingFrameHandler{}
		control := tc.sendTestPacket(0, []ackhandler.Frame{{Frame: &wire.PingFrame{}}}, nil)
		sendStallTestStream(tc, h)

		// An ACK for earlier control traffic disarms the normal no-ACK timer.
		time.Sleep(50 * time.Millisecond)
		ackStallTestPacket(t, c, control.PacketNumber)
		require.True(t, c.mp.failures.deadline(0).IsZero())
		tc.advanceToNextMultipathTimeout(t)
		require.True(t, path.streamGuard.stalled)
		require.True(t, c.mp.failures.potentiallyFailed(0))

		// A non-eliciting packet survives DeclareOutstandingLost. Its ACK
		// must not stand in for the recovery PING, even if it arrives fast.
		other := tc.sendTestPacket(0, nil, nil)
		require.NoError(t, c.triggerSending(monotime.Now()))
		require.Equal(t, 1, h.lost)
		require.Len(t, tc.pathPackets, 1)
		time.Sleep(10 * time.Millisecond)
		ackStallTestPacket(t, c, other.PacketNumber)
		require.True(t, c.mp.failures.potentiallyFailed(0))

		// The right packet number is not enough once the probe has expired.
		time.Sleep(c.mp.streamStallTimeout)
		ackStallTestPacket(t, c, tc.pathPackets[0].pn)
		require.True(t, c.mp.failures.potentiallyFailed(0))
		tc.advanceToNextMultipathTimeout(t)
		require.NoError(t, c.triggerSending(monotime.Now()))
		require.Len(t, tc.pathPackets, 2)
		time.Sleep(20 * time.Millisecond)
		ackStallTestPacket(t, c, tc.pathPackets[1].pn)
		require.False(t, c.mp.failures.potentiallyFailed(0))
		require.Zero(t, path.streamGuard)
		require.Equal(t, 1, h.lost)
	})
}

func TestMultipathStreamStallNeedsWorkingBackup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tc := newMPPathTestConn(t, protocol.PerspectiveClient, 3, 3)
		c := tc.conn
		path := c.mp.paths[0]
		sendStallTestStream(tc, &countingFrameHandler{})
		require.Zero(t, path.streamGuard.next) // disabled by default
		c.mp.streamStallTimeout = time.Second
		deadline := monotime.Now().Add(c.mp.streamStallTimeout)
		c.checkStreamStall(path, deadline)
		require.False(t, path.failureDue) // no alternate

		require.NoError(t, c.peerConnIDs.Add(newTestPathNewConnectionIDFrame(1, 0)))
		tc.openTestPath(t, tc.newTestPath(newMockPathConn(tc.mockCtrl, tc.remoteAddr, connCapabilities{})))
		c.checkStreamStall(path, deadline)
		require.False(t, path.failureDue) // both paths available
		c.mp.paths[1].status = PathStatusBackup
		c.mp.failures.markStalled(1)
		c.checkStreamStall(path, deadline)
		require.False(t, c.mp.failures.potentiallyFailed(0)) // failed backup

		c.mp.failures.acked(1, 0)
		c.mp.paths[1].status = PathStatusAvailable
		path.status = PathStatusBackup // outstanding data on the old primary
		c.checkStreamStall(path, deadline)
		require.True(t, path.failureDue)
	})
}

func TestMultipathStreamStallRechecksOutstanding(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tc := newMPCopiesTestConn(t)
		c := tc.conn
		c.mp.streamStallTimeout = minPathFailureTimeout
		c.mp.paths[1].status = PathStatusBackup
		h := &countingFrameHandler{}
		first := sendStallTestStream(tc, h)
		time.Sleep(100 * time.Millisecond)
		ackStallTestPacket(t, c, first)
		second := sendStallTestStream(tc, h)
		due := monotime.Now().Add(c.mp.streamStallTimeout)
		tc.advanceToNextMultipathTimeout(t)
		require.Equal(t, due, c.mp.paths[0].streamGuard.next)
		ackStallTestPacket(t, c, second)
		tc.advanceToNextMultipathTimeout(t)
		require.Zero(t, c.mp.paths[0].streamGuard)
		require.False(t, c.mp.failures.potentiallyFailed(0))
		require.Equal(t, 2, h.acked)
		require.Zero(t, h.lost)
	})
}

func TestMultipathStreamStallLastPath(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tc := newMPCopiesTestConn(t)
		c := tc.conn
		c.mp.streamStallTimeout = time.Second
		p := c.mp.paths[1]
		p.status = PathStatusBackup
		c.mp.failures.markStalled(1)
		p.streamGuard.stalled = true
		require.True(t, c.hasResponsiveAlternative(p))
		sendStallTestStream(tc, &countingFrameHandler{})
		c.checkStreamStall(c.mp.paths[0], monotime.Now().Add(time.Second))
		require.False(t, c.hasResponsiveAlternative(p))
		require.False(t, c.mp.failures.potentiallyFailed(0))
		c.multipathAckReceived(p, &wire.AckFrame{}, monotime.Now())
		require.False(t, c.mp.failures.potentiallyFailed(1))
	})
}
