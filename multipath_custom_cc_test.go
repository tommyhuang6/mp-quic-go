package quic

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/qoke/mp-quic-go/internal/congestion"
	"github.com/qoke/mp-quic-go/internal/monotime"

	"github.com/stretchr/testify/require"
)

type testPathCC struct {
	controller           MultipathController
	lastSent, flight     int64
	acked, lost          int
	badOrder, persistent bool
}

func (c *testPathCC) TimeUntilSend(int64) time.Time  { return time.Time{} }
func (c *testPathCC) HasPacingBudget(time.Time) bool { return true }
func (c *testPathCC) CanSend(n int64) bool           { return n < c.GetCongestionWindow() }
func (c *testPathCC) MaybeExitSlowStart()            {}
func (c *testPathCC) OnPersistentCongestion()        { c.persistent = true }
func (c *testPathCC) OnRetransmissionTimeout(bool)   {}
func (c *testPathCC) SetMaxDatagramSize(int64)       {}
func (c *testPathCC) InSlowStart() bool              { return false }
func (c *testPathCC) InRecovery() bool               { return false }
func (c *testPathCC) GetCongestionWindow() int64     { return 32000 }
func (c *testPathCC) OnPacketSent(_ time.Time, flight, pn, _ int64, _ bool) {
	c.badOrder = c.badOrder || pn <= c.lastSent
	c.lastSent, c.flight = pn, flight
}
func (c *testPathCC) OnCongestionEventEx(_ int64, _ time.Time, acked, lost []CCPacket) {
	c.acked += len(acked)
	c.lost += len(lost)
}

func (c *testPathCC) BindMultipathController(controller MultipathController) {
	c.controller = controller
}

func TestMultipathCCFactory(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		paths := make(map[uint64]*testPathCC)
		p := newMultipathPathTestPair(t, multipathPathTestOpts{
			clientConf: func(c *Config) {
				c.MultipathCongestionControl = MultipathCongestionControlOLIA
				c.MultipathCCFactory = func(id uint64, _ int64, _ CCRTTStats) MultipathCC {
					paths[id] = &testPathCC{lastSent: -1}
					return paths[id]
				}
			},
		})
		require.Nil(t, p.client.mp.olia)
		p.openPath(t)
		p.transfer(t, randomData(500<<10))
		synctest.Wait()
		require.Len(t, paths, 2)
		for _, cc := range paths {
			require.Equal(t, p.client.multipathController, cc.controller)
			require.False(t, cc.badOrder)
			require.Positive(t, cc.acked)
		}
		p.close(t)
	})
}

func TestPathCCAdapterRecovery(t *testing.T) {
	cc := &testPathCC{lastSent: -1}
	f := newMultipathCCFactory(func(uint64, int64, CCRTTStats) MultipathCC { return cc })
	a := f(0, nil, 1200).(*pathCCAdapter)
	a.TakeOverState(congestion.State{CongestionWindow: 4800, LargestSentAtLastCutback: 7})
	require.False(t, a.CanSend(4800))
	now := monotime.Now()
	a.OnPacketSent(now, 1200, 1, 1200, true)
	require.Zero(t, cc.flight)
	a.OnPacketAcked(0, 1200, 1200, now)
	require.True(t, a.InRecovery())
	a.OnPacketAcked(1, 1200, 1200, now)
	a.FlushCongestionEvent(1200, now)
	require.False(t, a.InRecovery())
	require.Equal(t, 1, cc.acked)
	a.OnPacketSent(now, 1200, 2, 1200, true)
	a.OnCongestionEvent(2, 0, 1200)
	a.OnPacketAcked(2, 1200, 1200, now)
	a.FlushCongestionEvent(1200, now)
	require.EqualValues(t, 22400, a.GetCongestionWindow())
	require.Zero(t, cc.lost)
	a.OnPacketSent(now, 1200, 3, 1200, true)
	a.OnCongestionEvent(3, 1200, 1200)
	a.OnPersistentCongestion()
	a.FlushCongestionEvent(1200, now)
	require.Equal(t, 1, cc.lost)
	require.True(t, cc.persistent)
}
