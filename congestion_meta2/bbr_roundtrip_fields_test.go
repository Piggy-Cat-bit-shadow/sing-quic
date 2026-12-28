package congestion

import (
	"testing"

	"github.com/sagernet/quic-go/monotime"
)

func TestBBRProbeRttEntryAnchorsCurrentRoundTripAtLastSentPacket(t *testing.T) {
	sender := NewBbrSenderWithProfile(1200, ProfileStandard)
	sender.mode = bbrModeProbeBw
	sender.lastSentPacket = 41
	sender.currentRoundTripEnd = 7 // stale round end before ProbeRTT entry
	sender.bytesInFlight = 0
	sender.probeRttRoundPassed = true

	now := monotime.Now()
	sender.maybeEnterOrExitProbeRtt(now, false, true)

	if sender.mode != bbrModeProbeRtt {
		t.Fatalf("mode = %v, want ProbeRTT", sender.mode)
	}
	if sender.currentRoundTripEnd != sender.lastSentPacket {
		t.Fatalf("currentRoundTripEnd = %d, want lastSentPacket %d on ProbeRTT entry",
			sender.currentRoundTripEnd, sender.lastSentPacket)
	}
	if sender.probeRttRoundPassed {
		t.Fatal("entering ProbeRTT must reset probeRttRoundPassed")
	}

	// The old stale round end made an ACK for a packet sent before ProbeRTT entry
	// look like the start of a new round, allowing the premature exit this fix
	// prevents. The anchored round end stays open until an ACK beyond lastSentPacket.
	rounds := sender.roundTripCount
	if sender.updateRoundTripCounter(sender.lastSentPacket) {
		t.Fatal("ACK up to lastSentPacket unexpectedly advanced the ProbeRTT round")
	}
	if sender.roundTripCount != rounds {
		t.Fatalf("roundTripCount = %d, want %d before an ACK beyond lastSentPacket", sender.roundTripCount, rounds)
	}
	if !sender.updateRoundTripCounter(sender.lastSentPacket + 1) {
		t.Fatal("ACK beyond lastSentPacket did not advance the round")
	}
	if sender.roundTripCount != rounds+1 {
		t.Fatalf("roundTripCount = %d, want %d", sender.roundTripCount, rounds+1)
	}
}

func TestMaxAckHeightTrackerStoresEventRoundTrip(t *testing.T) {
	const (
		bandwidth  = Bandwidth(1_000_000)
		eventRound = roundTripCount(9)
	)
	tracker := newMaxAckHeightTracker(10)
	now := monotime.Now()

	if got := tracker.Update(bandwidth, false, 3, 10, invalidPacketNumber, now, 500); got != 0 {
		t.Fatalf("initial epoch Update returned %d, want 0", got)
	}
	if got := tracker.Update(bandwidth, false, eventRound, 10, 11, now, 0); got != 500 {
		t.Fatalf("aggregation Update returned %d, want 500", got)
	}
	event := tracker.maxAckHeightFilter.GetBest()
	if event.round != eventRound {
		t.Fatalf("extraAckedEvent.round = %d, want roundTripCount %d", event.round, eventRound)
	}
	if event.round == 0 {
		t.Fatal("new aggregation event lost its round identity and would be reinserted at round zero")
	}
}
