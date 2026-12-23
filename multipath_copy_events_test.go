package quic

import (
	"testing"
	"testing/synctest"

	"github.com/qoke/mp-quic-go/internal/ackhandler"
	"github.com/qoke/mp-quic-go/internal/monotime"
	"github.com/qoke/mp-quic-go/internal/protocol"
	"github.com/qoke/mp-quic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

type copyEventRecorder struct {
	sent, acked, lost []PathEvent
}

func (r *copyEventRecorder) OnPacketSent(e PathEvent)  { r.sent = append(r.sent, e) }
func (r *copyEventRecorder) OnPacketAcked(e PathEvent) { r.acked = append(r.acked, e) }
func (r *copyEventRecorder) OnPacketLost(e PathEvent)  { r.lost = append(r.lost, e) }

func TestMultipathDuplicatePacketLifecycle(t *testing.T) {
	for _, mode := range []string{"observer", "fanout"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				tc := newMPCopiesTestConn(t)
				c := tc.conn
				rec := &copyEventRecorder{}
				c.multipathObserver = rec
				if mode == "fanout" {
					c.multipathReinjectionManager = NewMultipathReinjectionManager(NewMultipathReinjectionPolicy())
				}
				c.setupMultipathObservers()

				// Lose the first copy, ACK the second and two ordinary packets
				// on the same path. Neither ACK nor loss occurs during sendFrameCopies.
				for _, id := range []protocol.StreamID{0, 4} {
					f := &wire.StreamFrame{StreamID: id, Data: []byte("request"), DataLenPresent: true}
					c.sendFrameCopies(c.mp.paths[0], []wire.Frame{f}, monotime.Now())
				}
				require.Len(t, rec.sent, 2)
				require.True(t, rec.sent[0].IsDuplicate)
				require.True(t, rec.sent[1].IsDuplicate)
				pns := []protocol.PacketNumber{rec.sent[1].PacketNumber}
				for range 2 {
					p := tc.sendTestPacket(0, []ackhandler.Frame{{Frame: &wire.PingFrame{}}}, nil)
					pns = append(pns, p.PacketNumber)
				}
				ack := &wire.AckFrame{PathID: 0, HasPathID: true, AckRanges: ackRangesFor(pns)}
				require.NoError(t, handleTestFrame(t, c, ack, protocol.Encryption1RTT))
				require.Len(t, rec.lost, 1)
				require.Equal(t, rec.sent[0].PacketNumber, rec.lost[0].PacketNumber)
				require.True(t, rec.lost[0].IsDuplicate)
				require.Len(t, rec.acked, 3)
				for i, e := range rec.acked {
					require.Equal(t, pns[i], e.PacketNumber)
					require.Equal(t, i == 0, e.IsDuplicate)
				}
			})
		})
	}
}
