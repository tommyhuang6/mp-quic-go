package quic

import (
	"testing"
	"testing/synctest"

	"github.com/qoke/mp-quic-go/internal/monotime"
	"github.com/qoke/mp-quic-go/internal/protocol"

	"github.com/stretchr/testify/require"
)

// Limit the mock sender to one more packet across all paths.
type recoveryPingQueue struct {
	sender
	tc    *mpPathTestConn
	limit int
}

func (q *recoveryPingQueue) WouldBlock() bool { return len(q.tc.sent) >= q.limit }

func TestMultipathRecoveryPingQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tc := newMPCopiesTestConn(t)
		c := tc.conn
		require.NoError(t, c.peerConnIDs.Add(newTestPathNewConnectionIDFrame(2, 0)))
		tc.openTestPath(t, tc.newTestPath(newMockPathConn(tc.mockCtrl, tc.remoteAddr, connCapabilities{})))

		// Two paths need recovery, with path 2 available to carry data.
		for _, id := range []protocol.PathID{0, 1} {
			c.mp.failures.markStalled(id)
			c.mp.paths[id].pingDue = true
		}
		q := &recoveryPingQueue{sender: c.sendQueue, tc: tc, limit: len(tc.sent) + 1}
		c.sendQueue = q
		require.NoError(t, c.sendMultipathPTOProbes(monotime.Now()))
		require.Len(t, tc.pathPackets, 1)
		require.Equal(t, protocol.PathID(0), tc.pathPackets[0].pathID)
		require.False(t, c.mp.paths[0].pingDue)
		require.True(t, c.mp.paths[1].pingDue)

		q.limit++
		require.NoError(t, c.sendMultipathPTOProbes(monotime.Now()))
		require.Len(t, tc.pathPackets, 2)
		require.Equal(t, protocol.PathID(1), tc.pathPackets[1].pathID)
		require.False(t, c.mp.paths[1].pingDue)
	})
}
