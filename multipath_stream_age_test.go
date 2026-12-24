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

func TestMultipathStreamAgeAcrossPTO(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tc := newMPCopiesTestConn(t)
		c := tc.conn
		c.mp.streamStallTimeout = 900 * time.Millisecond
		c.mp.paths[1].status = PathStatusBackup
		h := &countingFrameHandler{}
		stuck := ackhandler.StreamFrame{Frame: &wire.StreamFrame{StreamID: 4, Data: []byte("gap")}, Handler: h}
		start := monotime.Now()
		tc.sendTestPacket(0, nil, []ackhandler.StreamFrame{stuck})
		for i := 0; i < 2; i++ {
			time.Sleep(300 * time.Millisecond)
			// ACKs on unrelated traffic reset the no-ACK timer only.
			c.mp.failures.acked(0, 100*time.Millisecond)
			require.True(t, c.sentPacketHandler.QueueProbePacketForPath(0))
			if i == 1 {
				// Earlier packet number doesn't imply older bytes.
				sendStallTestStream(tc, &countingFrameHandler{})
			}
			tc.sendTestPacket(0, nil, []ackhandler.StreamFrame{stuck})
		}
		require.Equal(t, 2, h.lost)
		tc.advanceToNextMultipathTimeout(t)
		require.Equal(t, start.Add(900*time.Millisecond), monotime.Now())
		require.True(t, c.mp.paths[0].streamGuard.stalled)
		require.False(t, c.mp.failures.potentiallyFailed(1))
	})
}

func TestMultipathStreamAgeSplitAndChangePath(t *testing.T) {
	c := &Conn{mp: newMultipathState(3, 3)}
	c.mp.streamStallTimeout = time.Second
	f := &wire.StreamFrame{StreamID: 4, Data: []byte("payload"), Fin: true}
	h := &countingFrameHandler{}
	t0 := monotime.Now()
	c.armStreamGuard(&mpPath{id: 1}, t0, []ackhandler.StreamFrame{{Frame: f, Handler: h}})
	head, split := f.MaybeSplitOffFrame(4, protocol.Version1)
	require.True(t, split)
	require.NotNil(t, head)
	defer head.PutBack()
	defer f.PutBack()
	require.Equal(t, t0, head.FirstSent)
	require.Equal(t, PathID(1), head.FirstSentPath)
	later := t0.Add(950 * time.Millisecond)
	c.armStreamGuard(c.mp.paths[0], later, []ackhandler.StreamFrame{{Frame: head, Handler: h}})
	require.Equal(t, later.Add(time.Second), c.mp.paths[0].streamGuard.next)
	require.Equal(t, t0, f.FirstSent)
	require.Equal(t, PathID(1), f.FirstSentPath)
}
