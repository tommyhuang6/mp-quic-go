package ackhandler

import (
	"testing"
	"time"

	"github.com/qoke/mp-quic-go/internal/congestion"
	"github.com/qoke/mp-quic-go/internal/monotime"
	"github.com/qoke/mp-quic-go/internal/protocol"
	"github.com/qoke/mp-quic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

type congestionBatch struct {
	prior       protocol.ByteCount
	at          monotime.Time
	acked, lost int
}

type batchRecorder struct {
	congestion.SendAlgorithmWithDebugInfos
	pending congestionBatch
	batches []congestionBatch
	sent    int
}

func (b *batchRecorder) OnPacketSent(monotime.Time, protocol.ByteCount, protocol.PacketNumber, protocol.ByteCount, bool) {
	b.sent++
}

func (b *batchRecorder) OnPacketAcked(protocol.PacketNumber, protocol.ByteCount, protocol.ByteCount, monotime.Time) {
	b.pending.acked++
}

func (b *batchRecorder) OnCongestionEvent(protocol.PacketNumber, protocol.ByteCount, protocol.ByteCount) {
	b.pending.lost++
}

func (b *batchRecorder) FlushCongestionEvent(prior protocol.ByteCount, at monotime.Time) {
	b.pending.prior, b.pending.at = prior, at
	b.batches = append(b.batches, b.pending)
	b.pending = congestionBatch{}
}

func TestMultipathCongestionBatches(t *testing.T) {
	h := newMultipathSentPacketHandler(protocol.PerspectiveClient, false, nil)
	now := monotime.Now()
	confirmHandshake(h, now)
	h.AddPath(1, true)
	b := &batchRecorder{SendAlgorithmWithDebugInfos: h.paths[1].congestion}
	h.paths[1].congestion = b
	tracker := newPathPacketTracker()
	sendPathPacket(h, tracker, 0, now, 500) // excluded from path 1's flight size
	var pns [5]protocol.PacketNumber
	for i := range pns {
		pns[i] = sendPathPacket(h, tracker, 1, now, 1000)
	}
	ackTime := now.Add(80 * time.Millisecond)
	_, err := h.ReceivedAck(pathAck(1, pns[3], pns[4]), protocol.Encryption1RTT, ackTime)
	require.NoError(t, err)
	require.Equal(t, []congestionBatch{{5000, ackTime, 2, 2}}, b.batches)

	timeout := h.GetLossDetectionTimeout()
	require.NoError(t, h.OnLossDetectionTimeout(timeout))
	require.Equal(t, []congestionBatch{{5000, ackTime, 2, 2}, {1000, timeout, 0, 1}}, b.batches)

	sendPathPacket(h, tracker, 1, timeout, 900)
	h.DeclareOutstandingLost(1, timeout)
	require.Len(t, b.batches, 3)
	require.Equal(t, congestionBatch{900, timeout, 0, 1}, b.batches[2])
}

func TestMultipathCongestionBatchIgnoresHandshakeSpaces(t *testing.T) {
	h := newMultipathSentPacketHandler(protocol.PerspectiveClient, false, nil)
	b := &batchRecorder{SendAlgorithmWithDebugInfos: h.appData.congestion}
	h.appData.congestion = b
	now := monotime.Now()
	var tracker packetTracker
	for _, level := range []protocol.EncryptionLevel{protocol.EncryptionInitial, protocol.EncryptionHandshake} {
		var pn protocol.PacketNumber
		for range 4 {
			pn = h.PopPacketNumber(0, level)
			h.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []Frame{tracker.NewPingFrame(pn)}, level, protocol.ECNNon, 1200, false, false, 0)
		}
		_, err := h.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pn)}, level, now.Add(80*time.Millisecond))
		require.NoError(t, err)
	}
	require.Zero(t, b.sent)
	require.Empty(t, b.batches)
	require.Zero(t, b.pending)
}
