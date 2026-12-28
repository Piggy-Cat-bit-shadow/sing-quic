package congestion

import (
	"math"
	"testing"
	"time"

	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/monotime"
)

func TestBytesFromBandwidthAndTimeDeltaUsesMicrosecondsAndHandlesEdges(t *testing.T) {
	tests := []struct {
		name      string
		bandwidth Bandwidth
		delta     time.Duration
		want      congestion.ByteCount
	}{
		{name: "8Gbps one second", bandwidth: 8_000_000_000, delta: time.Second, want: 1_000_000_000},
		// The old nanosecond product was 10^19 and wrapped int64 at this normal link rate.
		{name: "10Gbps one second old overflow", bandwidth: 10_000_000_000, delta: time.Second, want: 1_250_000_000},
		{name: "10Gbps fractional seconds", bandwidth: 10_000_000_000, delta: 1500 * time.Millisecond, want: 1_875_000_000},
		{name: "zero delta", bandwidth: 10_000_000_000, delta: 0, want: 0},
		{name: "positive sub-microsecond", bandwidth: 10_000_000_000, delta: 500 * time.Nanosecond, want: 0},
		{name: "negative nanosecond", bandwidth: 10_000_000_000, delta: -time.Nanosecond, want: 0},
		{name: "negative second", bandwidth: 10_000_000_000, delta: -time.Second, want: 0},
		{name: "zero bandwidth", bandwidth: 0, delta: time.Second, want: 0},
		{name: "maximum bandwidth one second", bandwidth: Bandwidth(math.MaxUint64), delta: time.Second, want: congestion.ByteCount(math.MaxUint64 / 8)},
		{name: "positive overflow saturates", bandwidth: Bandwidth(math.MaxUint64), delta: 5 * time.Second, want: congestion.ByteCount(math.MaxInt64)},
		{name: "positive overflow high half saturates", bandwidth: Bandwidth(math.MaxUint64), delta: 10 * time.Second, want: congestion.ByteCount(math.MaxInt64)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := bytesFromBandwidthAndTimeDelta(test.bandwidth, test.delta)
			if got != test.want {
				t.Fatalf("bytesFromBandwidthAndTimeDelta(%d, %s) = %d, want %d",
					test.bandwidth, test.delta, got, test.want)
			}
			if got < 0 {
				t.Fatalf("bytesFromBandwidthAndTimeDelta(%d, %s) returned negative %d",
					test.bandwidth, test.delta, got)
			}
		})
	}
}

func TestPacerMaxBurstUsesFourMinPacingDelays(t *testing.T) {
	if congestion.MinPacingDelay != time.Millisecond {
		t.Fatalf("congestion.MinPacingDelay = %s, want 1ms", congestion.MinPacingDelay)
	}
	const datagramSize = congestion.ByteCount(1200)

	tests := []struct {
		name         string
		bandwidth    congestion.ByteCount
		wantMaxBurst congestion.ByteCount
	}{
		// 4ms * 10,000,000 bytes/s = 40,000 bytes; old 2ms produced only 20,000.
		{name: "bandwidth term at four ms", bandwidth: 10_000_000, wantMaxBurst: 40_000},
		// 4ms * 1,000,000 bytes/s = 4,000 < 10 packets * 1200.
		{name: "packet floor wins", bandwidth: 1_000_000, wantMaxBurst: 12_000},
		{name: "zero bandwidth keeps packet floor", bandwidth: 0, wantMaxBurst: 12_000},
		{name: "negative bandwidth cannot reduce floor", bandwidth: -1, wantMaxBurst: 12_000},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			p := NewPacer(datagramSize, func() congestion.ByteCount { return test.bandwidth })
			if got := p.maxBurstSize(); got != test.wantMaxBurst {
				t.Fatalf("maxBurstSize() = %d, want %d", got, test.wantMaxBurst)
			}
			if got := p.Budget(monotime.Now()); got != test.wantMaxBurst {
				t.Fatalf("initial Budget() = %d, want %d", got, test.wantMaxBurst)
			}
		})
	}

	p := NewPacer(datagramSize, func() congestion.ByteCount { return 10_000_000 })
	p.SetMaxDatagramSize(5000)
	if got, want := p.maxBurstSize(), congestion.ByteCount(50_000); got != want {
		t.Fatalf("maxBurstSize after SetMaxDatagramSize = %d, want packet floor %d", got, want)
	}
}

var b233BenchmarkSink congestion.ByteCount

func BenchmarkBytesFromBandwidthAndTimeDelta(b *testing.B) {
	var total congestion.ByteCount
	for i := 0; i < b.N; i++ {
		total += bytesFromBandwidthAndTimeDelta(Bandwidth(8_000_000_000+uint64(i&1)), time.Second)
	}
	b233BenchmarkSink = total
}

func BenchmarkPacerMaxBurstSize(b *testing.B) {
	p := NewPacer(1200, func() congestion.ByteCount { return 10_000_000 })
	var total congestion.ByteCount
	for i := 0; i < b.N; i++ {
		total += p.maxBurstSize()
	}
	b233BenchmarkSink = total
}
