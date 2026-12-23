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

type waitTestHandler struct {
	ackhandler.SentPacketHandler
	flight ByteCount
	mode   ackhandler.SendMode
	until  monotime.Time
}

func (h *waitTestHandler) BytesInFlight() ByteCount { return h.flight }
func (h *waitTestHandler) SendModeForPath(id PathID, _ monotime.Time) ackhandler.SendMode {
	if id == 0 {
		return h.mode
	}
	return ackhandler.SendAny
}
func (h *waitTestHandler) TimeUntilSendForPath(PathID) monotime.Time { return h.until }

type waitTestSelector struct{ retransmit bool }

func (s *waitTestSelector) SelectPath(ctx PathSelectionContext) (PathInfo, bool) {
	s.retransmit = ctx.HasRetransmission
	return ctx.Paths[0], true
}

type waitTestController struct {
	waitTestSelector
	calls int
}

func (s *waitTestController) ShouldWaitForPacedPath(ready, paced PathID, delay time.Duration, flight ByteCount) bool {
	s.calls++
	return ready == 1 && paced == 0 && delay <= 2*time.Millisecond && flight >= 4800
}

type waitTestPacker struct {
	packer
	ackAttempts int
}

func (p *waitTestPacker) PackAckOnlyPacket(ByteCount, monotime.Time, protocol.Version, PathID) (shortHeaderPacket, *packetBuffer, error) {
	p.ackAttempts++
	return shortHeaderPacket{}, nil, errNothingToPack
}

func TestMultipathPacingWaitBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newMPCopiesTestConn(t).conn
		now := monotime.Now()
		h := &waitTestHandler{c.sentPacketHandler, 4800, ackhandler.SendPacingLimited, now.Add(2 * time.Millisecond)}
		c.sentPacketHandler = h
		c.framer.AddActiveStream(0, &SendStream{})
		ctrl := &waitTestController{}
		c.multipathController = ctrl
		p := &waitTestPacker{packer: c.packer}
		c.packer = p

		require.NoError(t, c.sendMultipathPackets(now))
		require.Equal(t, h.until, c.pacingDeadline)
		require.Equal(t, 1, p.ackAttempts)
		require.Equal(t, 1, ctrl.calls)

		// An ACK may spend pacing budget. It must not roll the wait forward.
		h.until = h.until.Add(time.Millisecond)
		paths := []*mpPath{c.mp.paths[0], c.mp.paths[1]}
		selected, wait := c.selectMultipathSendPath(paths, now.Add(time.Millisecond))
		require.Same(t, paths[1], selected)
		require.Zero(t, wait)
		require.Equal(t, 1, ctrl.calls)
	})
}

func TestMultipathPacingWaitGuards(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := newMPCopiesTestConn(t).conn
		now := monotime.Now()
		h := &waitTestHandler{c.sentPacketHandler, 4800, ackhandler.SendPacingLimited, now.Add(time.Millisecond)}
		c.sentPacketHandler = h
		ctrl := &waitTestController{}
		c.multipathController = ctrl
		paths := []*mpPath{c.mp.paths[0], c.mp.paths[1]}
		noWait := func(paths []*mpPath) {
			t.Helper()
			selected, wait := c.selectMultipathSendPath(paths, now)
			require.NotNil(t, selected)
			require.Zero(t, wait)
			require.Zero(t, ctrl.calls)
		}
		c.framer = newFramer(nil)
		noWait(paths) // no STREAM data
		c.framer.AddActiveStream(0, &SendStream{})
		noWait(paths[1:])
		noWait(append(paths, &mpPath{id: 2, state: mpPathActive}))
		h.mode = ackhandler.SendAck // congestion limited, not paced
		noWait(paths)
		h.mode = ackhandler.SendPacingLimited
		h.flight = 4799
		noWait(paths)
		h.flight = 4800
		for _, d := range []time.Duration{-1, 0, 2*time.Millisecond + 1} {
			h.until = now.Add(d)
			noWait(paths)
		}
		h.until = now.Add(time.Millisecond)
		c.datagramQueue = newDatagramQueue(func() {}, c.logger)
		require.NoError(t, c.datagramQueue.Add(&wire.DatagramFrame{}))
		noWait(paths)
		c.datagramQueue.Pop()

		c.framer.AddStreamWithRetransmission(0, &SendStream{})
		noWait(paths)
		require.True(t, ctrl.retransmit)
		legacy := &waitTestSelector{}
		c.multipathController = legacy
		noWait(paths)
		require.False(t, legacy.retransmit)
		c.multipathController = ctrl
		c.framer.RemoveActiveStream(0)
		c.framer.AddActiveStream(0, &SendStream{})
		c.retransmissionQueue.addAppData(&wire.PingFrame{})
		noWait(paths)
		require.True(t, ctrl.retransmit)
	})
}
