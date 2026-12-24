package quic

import (
	"time"

	"github.com/qoke/mp-quic-go/internal/ackhandler"
	"github.com/qoke/mp-quic-go/internal/monotime"
	"github.com/qoke/mp-quic-go/internal/wire"
)

// Track retransmitted bytes, not packet numbers. The send stream reuses the
// original frame on loss and PTO; a switch gives the new path a full budget.
// No frame references survive here or in the timer.
func (c *Conn) armStreamGuard(path *mpPath, now monotime.Time, frames []ackhandler.StreamFrame) {
	g := &path.streamGuard
	for _, sf := range frames {
		f := sf.Frame
		if f == nil || sf.Handler == nil {
			continue // untracked copies
		}
		if f.FirstSent.IsZero() || f.FirstSentPath != path.id {
			f.FirstSent, f.FirstSentPath = now, path.id
		}
		// Don't advance a recovery probe or busy-loop on an overdue
		// retransmission while no other usable path exists.
		if g.stalled || g.overdue {
			continue
		}
		deadline := f.FirstSent.Add(c.mp.streamStallTimeout)
		if g.next.IsZero() || deadline.Before(g.next) {
			g.next = deadline
		}
	}
}

func streamFrameDeadline(f *wire.StreamFrame, id PathID, sent monotime.Time, timeout time.Duration) monotime.Time {
	if !f.FirstSent.IsZero() && f.FirstSentPath == id {
		sent = f.FirstSent
	}
	return sent.Add(timeout)
}
