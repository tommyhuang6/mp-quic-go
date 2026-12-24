package quic

import (
	"time"

	"github.com/qoke/mp-quic-go/internal/ackhandler"
	"github.com/qoke/mp-quic-go/internal/monotime"
	"github.com/qoke/mp-quic-go/internal/protocol"
	"github.com/qoke/mp-quic-go/internal/wire"
)

// streamStallGuard is owned by the connection run loop. next is a lazy
// recheck, not an assertion that the original data is still outstanding.
type streamStallGuard struct {
	next    monotime.Time
	stalled bool
	overdue bool          // the last usable path also has overdue data
	probes  [2]stallProbe // a PTO may send a pair of PINGs
}

type stallProbe struct {
	pn   protocol.PacketNumber
	sent monotime.Time
}

func (g *streamStallGuard) freshProbe(frame *wire.AckFrame, now monotime.Time, timeout time.Duration) bool {
	for _, p := range g.probes {
		if !p.sent.IsZero() && !now.Before(p.sent) && now.Sub(p.sent) < timeout && frame.AcksPacket(p.pn) {
			return true
		}
	}
	return false
}

// Do not lock traffic onto a stale standby. If even the last usable path
// has overdue data, resume normal ACK-based recovery on the other path.
func (c *Conn) hasResponsiveAlternative(path *mpPath) bool {
	for _, id := range c.mp.pathIDs {
		p := c.mp.paths[id]
		if p != path && p.usable() && !p.streamGuard.overdue && !c.mp.failures.potentiallyFailed(id) {
			return true
		}
	}
	return false
}

// Old ACKs can keep resetting the no-ACK detector as a queue grows, even
// after all useful STREAM delivery has stopped. Check the real sent history
// only when the timer fires; never retain frames or duplicate OnLost calls.
func (c *Conn) checkStreamStall(path *mpPath, now monotime.Time) {
	g := &path.streamGuard
	timeout := c.mp.streamStallTimeout
	g.next = 0
	g.overdue = false
	if g.stalled {
		// A slow ACK can cancel PTO without establishing recovery. Retry
		// on a bounded cadence, respecting congestion and pacing limits.
		g.next = now.Add(max(time.Second, timeout))
		if c.hasOtherWorkingPath(path.id) && c.sentPacketHandler.SendModeForPath(path.id, now) == ackhandler.SendAny {
			path.pingDue = true
		}
		return
	}
	if c.mp.failures.potentiallyFailed(path.id) {
		return
	}
	for p := range c.sentPacketHandler.OutstandingPackets(path.id) {
		if p.IsDuplicate {
			continue
		}
		for _, f := range p.StreamFrames {
			if f.Handler == nil || f.Frame == nil {
				continue
			}
			if deadline := streamFrameDeadline(f.Frame, path.id, p.SendTime, timeout); now.Before(deadline) {
				// An older byte range may have been retransmitted in a newer packet.
				if g.next.IsZero() || deadline.Before(g.next) {
					g.next = deadline
				}
				continue
			}
			// Require an explicit primary/backup pair. The blocked path can
			// itself be the former primary, with a gap left across a switch.
			for _, id := range c.mp.pathIDs {
				other := c.mp.paths[id]
				if id != path.id && other.usable() && (other.isBackup() || path.isBackup()) && !c.mp.failures.potentiallyFailed(id) {
					c.mp.failures.markStalled(path.id)
					c.pathFailureStateChanged(path, true)
					return
				}
			}
			g.overdue = true
			g.next = now.Add(timeout)
			return
		}
	}
}

func (d *pathFailureDetector) markStalled(id PathID) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.getOrCreate(id).potentiallyFailed = true
}
