package congestion

import (
	"testing"
	"time"

	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
	"github.com/sagernet/sing/common/logger"
	"github.com/stretchr/testify/require"
)

type fakeRTTStats struct{ rtt time.Duration }

func (s fakeRTTStats) MinRTT() time.Duration                  { return s.rtt }
func (s fakeRTTStats) LatestRTT() time.Duration               { return s.rtt }
func (s fakeRTTStats) SmoothedRTT() time.Duration             { return s.rtt }
func (s fakeRTTStats) MeanDeviation() time.Duration           { return 0 }
func (s fakeRTTStats) MaxAckDelay() time.Duration             { return 0 }
func (s fakeRTTStats) PTO(bool) time.Duration                 { return s.rtt }
func (s fakeRTTStats) UpdateRTT(time.Duration, time.Duration) {}
func (s fakeRTTStats) SetMaxAckDelay(time.Duration)           {}
func (s fakeRTTStats) SetInitialRTT(time.Duration)            {}

func TestBrutalCongestionWindowUsesRTTAndACKRate(t *testing.T) {
	sender := NewBrutalSender(1_000_000, 1200, false, logger.NOP())
	sender.SetRTTStatsProvider(fakeRTTStats{rtt: 0})
	require.EqualValues(t, 10240, sender.GetCongestionWindow(), "no RTT sample uses the fixed floor")
	sender.SetRTTStatsProvider(fakeRTTStats{rtt: 100 * time.Millisecond})
	require.EqualValues(t, 200_000, sender.GetCongestionWindow(), "bps * rtt * 2 / ackRate")

	now := monotime.Now()
	acked := make([]congestion.AckedPacketInfo, 40)
	lost := make([]congestion.LostPacketInfo, 10)
	sender.OnCongestionEventEx(0, now, acked, lost)
	require.InDelta(t, 0.8, sender.ackRate, 1e-9)
	require.EqualValues(t, 250_000, sender.GetCongestionWindow(),
		"a 0.8 ACK rate raises the window by dividing by the clamped rate")

	// Fewer than 50 samples keep the initial rate rather than using a noisy estimate.
	sender.pktInfoSlots = [pktInfoSlotCount]pktInfo{}
	sender.OnCongestionEventEx(0, now, make([]congestion.AckedPacketInfo, 49), nil)
	require.InDelta(t, 1.0, sender.ackRate, 1e-9)

	// A rate below the floor is clamped to 0.8, not followed down without bound.
	sender.pktInfoSlots = [pktInfoSlotCount]pktInfo{}
	sender.OnCongestionEventEx(0, now, make([]congestion.AckedPacketInfo, 10), make([]congestion.LostPacketInfo, 40))
	require.InDelta(t, 0.8, sender.ackRate, 1e-9)
}

func TestBrutalPacerBudgetAndTimeUntilSend(t *testing.T) {
	now := monotime.Now()
	bytesPerSecond := congestion.ByteCount(120_000)
	p := newPacer(1200, func() congestion.ByteCount { return bytesPerSecond })
	require.EqualValues(t, maxBurstPackets*1200, p.Budget(now))
	p.SentPacket(now, 1200)
	require.EqualValues(t, maxBurstPackets*1200-1200, p.Budget(now))
	require.LessOrEqual(t, p.Budget(now), p.maxBurstSize())

	p2 := newPacer(1200, func() congestion.ByteCount { return bytesPerSecond })
	p2.lastSentTime = now
	p2.budgetAtLastSent = 0
	until := p2.TimeUntilSend()
	require.False(t, until.IsZero())
	require.GreaterOrEqual(t, until.Sub(now), 10*time.Millisecond,
		"a 1200 byte packet at 120KB/s needs about 10ms before the next send")
	p2.SentPacket(until, 1200)
	require.EqualValues(t, 0, p2.budgetAtLastSent)
	p2.SetMaxDatagramSize(1452)
	require.Equal(t, congestion.ByteCount(1452), p2.maxDatagramSize)
}
