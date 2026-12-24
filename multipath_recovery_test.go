package quic

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/qoke/mp-quic-go/internal/ackhandler"
	"github.com/qoke/mp-quic-go/internal/monotime"
	"github.com/qoke/mp-quic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

func TestMultipathFallbackSilenceDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newMPCopiesTestConn(t).conn.mp
		d := m.failures
		start := monotime.Now().ToTime()
		ms := time.Millisecond
		check := func(srtt, want time.Duration) {
			t.Helper()
			d.acked(0, srtt)
			d.sent(0, start)
			require.Equal(t, start.Add(want+1), d.deadline(0))
			changed, failed := d.check(0, start.Add(want))
			require.False(t, changed || failed)
			changed, failed = d.check(0, d.deadline(0))
			require.True(t, changed && failed)
		}
		m.paths[1].status = PathStatusBackup
		check(250*ms, 1000*ms) // opt-out
		m.streamStallTimeout = 900 * ms
		check(100*ms, 500*ms)
		check(250*ms, 750*ms)
		check(6500*ms, 800*ms)
		m.paths[1].status = PathStatusAvailable
		check(250*ms, 1000*ms) // aggregation
		m.setPeerStatus(1, peerPathStatus{backup: true})
		check(250*ms, 750*ms) // peer-designated standby
		m.paths[1].state = mpPathValidating
		check(250*ms, 1000*ms) // not a usable backup yet
	})
}

func TestMultipathFallbackSilenceProbeRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tc := newMPCopiesTestConn(t)
		c := tc.conn
		c.mp.streamStallTimeout = 900 * time.Millisecond
		c.mp.paths[1].status = PathStatusBackup
		c.mp.failures.acked(0, 250*time.Millisecond)
		h := &countingFrameHandler{}
		start := monotime.Now()
		sendStallTestStream(tc, h)
		require.Equal(t, start.Add(750*time.Millisecond+1), c.mp.nextTimeout())
		tc.advanceToNextMultipathTimeout(t)
		require.True(t, c.mp.paths[0].streamGuard.stalled)
		old := tc.sendTestPacket(0, nil, nil)
		require.NoError(t, c.triggerSending(monotime.Now()))
		require.Equal(t, 1, h.lost)
		require.Len(t, tc.pathPackets, 1)

		time.Sleep(10 * time.Millisecond)
		ackStallTestPacket(t, c, old.PacketNumber)
		require.True(t, c.mp.failures.potentiallyFailed(0))
		time.Sleep(c.mp.streamStallTimeout)
		ackStallTestPacket(t, c, tc.pathPackets[0].pn)
		require.True(t, c.mp.failures.potentiallyFailed(0))
		tc.advanceToNextMultipathTimeout(t)
		require.NoError(t, c.triggerSending(monotime.Now()))
		require.Len(t, tc.pathPackets, 2)
		time.Sleep(20 * time.Millisecond)
		ackStallTestPacket(t, c, tc.pathPackets[1].pn)
		require.False(t, c.mp.failures.potentiallyFailed(0))
		require.Zero(t, c.mp.paths[0].streamGuard)
		require.Equal(t, 1, h.lost)
	})
}

func TestMultipathFallbackSilenceAllPaths(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tc := newMPCopiesTestConn(t)
		c := tc.conn
		c.mp.streamStallTimeout = 900 * time.Millisecond
		c.mp.paths[1].status = PathStatusBackup
		first := tc.sendTestPacket(0, []ackhandler.Frame{{Frame: &wire.PingFrame{}}}, nil)
		tc.sendTestPacket(1, []ackhandler.Frame{{Frame: &wire.PingFrame{}}}, nil)
		time.Sleep(time.Second)
		require.NoError(t, c.handleMultipathEvents(monotime.Now()))
		require.True(t, c.mp.failures.potentiallyFailed(0))
		require.True(t, c.mp.failures.potentiallyFailed(1))

		// No usable alternative: the first real ACK must break the tie.
		ackStallTestPacket(t, c, first.PacketNumber)
		require.False(t, c.mp.failures.potentiallyFailed(0))
		require.True(t, c.mp.failures.potentiallyFailed(1))
		require.Zero(t, c.mp.paths[0].streamGuard)
		require.NoError(t, c.triggerSending(monotime.Now()))
		require.Len(t, tc.pathPackets, 1)
		require.Equal(t, PathID(1), tc.pathPackets[0].pathID)
	})
}
