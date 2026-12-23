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

type streamGuardTestController struct {
	preferred PathID
	calls     int
	selected  []PathID
}

func (s *streamGuardTestController) PreferStreamPath(_ time.Time, _, _ PathID) (PathID, bool) {
	s.calls++
	return s.preferred, true
}

func (s *streamGuardTestController) SelectPath(ctx PathSelectionContext) (PathInfo, bool) {
	s.selected = s.selected[:0]
	for _, path := range ctx.Paths {
		s.selected = append(s.selected, path.ID)
	}
	return ctx.Paths[0], true
}

func TestMultipathStreamGuardBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newMPCopiesTestConn(t).conn
		now := monotime.Now()
		h := &waitTestHandler{SentPacketHandler: c.sentPacketHandler, mode: ackhandler.SendAck}
		c.sentPacketHandler = h
		c.framer = newFramer(nil)
		c.framer.AddActiveStream(0, &SendStream{})
		ctrl := &streamGuardTestController{preferred: 0}
		c.multipathController = ctrl
		p := &waitTestPacker{packer: c.packer}
		c.packer = p
		require.NoError(t, c.sendMultipathPackets(now))
		require.Equal(t, 1, ctrl.calls)
		require.Empty(t, ctrl.selected)
		require.Equal(t, 1, p.ackAttempts)
		require.Equal(t, blockModeNone, c.blocked)
		until := now.Add(maxStreamPathWait)
		require.Equal(t, until, c.pacingDeadline)

		// Pacing can wake earlier, but a later deadline can't postpone escape.
		h.mode = ackhandler.SendPacingLimited
		h.until = now.Add(2 * time.Millisecond)
		require.NoError(t, c.sendMultipathPackets(now.Add(time.Millisecond)))
		require.Equal(t, h.until, c.pacingDeadline)
		h.until = now.Add(time.Second)
		require.NoError(t, c.sendMultipathPackets(now.Add(2*time.Millisecond)))
		require.Equal(t, until, c.pacingDeadline)
		require.NoError(t, c.sendMultipathPackets(until))
		require.Equal(t, []PathID{1}, ctrl.selected)
		require.False(t, c.mp.hasPreferredPath)
		require.Len(t, c.mp.dataPaths, 2)
	})
}

func TestMultipathStreamGuardFreshAndLost(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newMPCopiesTestConn(t).conn
		now := monotime.Now()
		c.sentPacketHandler = &waitTestHandler{SentPacketHandler: c.sentPacketHandler, mode: ackhandler.SendAny}
		c.framer = newFramer(nil)
		ctrl := &streamGuardTestController{preferred: 1}
		c.multipathController = ctrl
		c.framer.AddActiveStream(0, &SendStream{})
		require.NoError(t, c.sendMultipathPackets(now))
		require.Equal(t, []PathID{1}, ctrl.selected)
		ctrl.preferred = 42 // invalid ID
		require.NoError(t, c.sendMultipathPackets(now))
		require.Equal(t, []PathID{0, 1}, ctrl.selected)
		ctrl.preferred = 0
		c.framer.AddStreamWithRetransmission(4, &SendStream{})
		require.NoError(t, c.sendMultipathPackets(now)) // mixed
		require.Equal(t, []PathID{0, 1}, ctrl.selected)
		c.framer.RemoveActiveStream(0)
		require.NoError(t, c.sendMultipathPackets(now)) // repair only
		require.Equal(t, []PathID{0, 1}, ctrl.selected)
		require.Equal(t, 2, ctrl.calls)
	})
}

func TestMultipathStreamGuardBypass(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newMPCopiesTestConn(t).conn
		h := &waitTestHandler{SentPacketHandler: c.sentPacketHandler, mode: ackhandler.SendAny}
		c.sentPacketHandler = h
		c.framer = newFramer(nil)
		ctrl := &streamGuardTestController{preferred: 1}
		paths := []*mpPath{c.mp.paths[0], c.mp.paths[1]}
		bypass := func() {
			t.Helper()
			require.Len(t, c.streamSendPaths(ctrl, paths, monotime.Now()), 2)
			require.Zero(t, ctrl.calls)
		}
		bypass() // no pending STREAM
		c.framer.AddActiveStream(0, &SendStream{})
		h.mode = ackhandler.SendPTOAppData
		bypass()
		h.mode = ackhandler.SendNone
		bypass()
		h.mode = ackhandler.SendAny
		c.reinjectionPathQueue = []PathID{0}
		bypass()
		c.reinjectionPathQueue = nil
		c.datagramQueue = newDatagramQueue(func() {}, c.logger)
		require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{}))
		bypass()
		c.datagramQueue.Pop()
		paths[0].frames = []ackhandler.Frame{{Frame: &wire.PathResponseFrame{}}}
		bypass()
		paths[0].frames = nil
		paths[1].failureDue = true
		bypass()
		paths[1].failureDue = false
		c.framer.QueueControlFrame(&wire.PingFrame{})
		bypass()
	})
}
