package congestion

import (
	"testing"
	"time"

	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/sing/common/logger"
	"github.com/stretchr/testify/require"
)

func TestRound26BrutalWindowCoversAtLeastOneDatagram(t *testing.T) {
	const datagram = 1200
	sender := NewBrutalSender(16_384, datagram, false, logger.NOP())
	sender.SetRTTStatsProvider(fakeRTTStats{rtt: time.Millisecond})
	// The rate/RTT product is smaller than one datagram here. The reference
	// Brutal sender floors the window at maxDatagramSize and accepts equality
	// in CanSend; otherwise a valid packet fills an under-sized window and can
	// block the send path until an ACK arrives.
	require.GreaterOrEqual(t, sender.GetCongestionWindow(), congestion.ByteCount(datagram),
		"Brutal congestion window must cover at least one max-size datagram")
	require.True(t, sender.CanSend(congestion.ByteCount(datagram)),
		"one datagram in flight must remain sendable at the minimum window")
}
