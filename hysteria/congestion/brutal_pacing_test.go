package congestion

import (
	"testing"

	"github.com/sagernet/quic-go/monotime"
	"github.com/sagernet/sing/common/logger"
)

// Upstream 98d3df1 supersedes the local 5253224 guard for Brutal: every sent
// packet, including an ACK-only one, is charged to the pacer so its clock moves.
func TestBrutalACKOnlyConsumesPacer(t *testing.T) {
	sender := NewBrutalSender(100*1000*1000, 1200, false, logger.NOP())
	now := monotime.Now()
	initialBudget := sender.pacer.budgetAtLastSent

	sender.OnPacketSent(now, 0, 1, 1200, false)
	if sender.pacer.lastSentTime.IsZero() {
		t.Fatal("ACK-only packet did not update the pacer's last-sent time")
	}
	if sender.pacer.budgetAtLastSent == initialBudget {
		t.Fatal("ACK-only packet did not consume pacing budget")
	}

	sender.OnPacketSent(now, 0, 2, 1200, true)
	if sender.pacer.lastSentTime.IsZero() {
		t.Fatal("retransmittable packet did not update the pacer's last-sent time")
	}
}
