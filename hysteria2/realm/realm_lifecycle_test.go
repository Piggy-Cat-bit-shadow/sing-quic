package realm

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Discover must observe context cancellation while it is blocked waiting for a
// STUN response. Without a cancellation-aware read deadline it waits for the
// whole first attempt timeout (500ms) before noticing.
func TestDiscoverReturnsPromptlyOnContextCancel(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer server.Close()
	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer client.Close()

	serverAddr := server.LocalAddr().(*net.UDPAddr).AddrPort()
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()
	started := time.Now()
	_, err = Discover(ctx, client, []netip.AddrPort{serverAddr})
	elapsed := time.Since(started)
	require.Error(t, err)
	require.Less(t, elapsed, 300*time.Millisecond,
		"Discover must return when its context is cancelled, not after the first 500ms STUN timeout")
}

// cancelRacePacketConn deterministically forces the interleaving where the
// cancellation callback installs its immediate read deadline and completes
// before the next attempt installs a future deadline. Without serializing all
// deadline writes, the attempt overwrites the immediate deadline and the read
// blocks for its full 500ms/2s/4s timeout.
type cancelRacePacketConn struct {
	net.PacketConn
	cancel        func()
	cancelOnWrite int

	mu              sync.Mutex
	writes          int
	cancelTriggered bool
	immediate       chan struct{}
	immediateOnce   sync.Once
}

func (c *cancelRacePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	c.writes++
	writeNumber := c.writes
	c.mu.Unlock()
	if writeNumber == c.cancelOnWrite {
		c.mu.Lock()
		c.cancelTriggered = true
		c.mu.Unlock()
		c.cancel()
		select {
		case <-c.immediate:
		case <-time.After(2 * time.Second):
			return 0, errors.New("cancellation callback never installed its immediate read deadline")
		}
	}
	return c.PacketConn.WriteTo(p, addr)
}

func (c *cancelRacePacketConn) SetReadDeadline(deadline time.Time) error {
	err := c.PacketConn.SetReadDeadline(deadline)
	c.mu.Lock()
	triggered := c.cancelTriggered
	c.mu.Unlock()
	if triggered && !deadline.IsZero() && time.Until(deadline) <= 200*time.Millisecond {
		c.immediateOnce.Do(func() { close(c.immediate) })
	}
	return err
}

func TestDiscoverCancelInterleavesWithAttemptDeadline(t *testing.T) {
	for _, testCase := range []struct {
		name          string
		cancelOnWrite int
		maxElapsed    time.Duration
	}{
		{name: "first attempt after cancel", cancelOnWrite: 1, maxElapsed: 300 * time.Millisecond},
		{name: "second attempt after retry", cancelOnWrite: 2, maxElapsed: 1200 * time.Millisecond},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			require.NoError(t, err)
			defer server.Close()
			client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			require.NoError(t, err)
			defer client.Close()

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			conn := &cancelRacePacketConn{
				PacketConn:    client,
				cancel:        cancel,
				cancelOnWrite: testCase.cancelOnWrite,
				immediate:     make(chan struct{}),
			}
			serverAddr := server.LocalAddr().(*net.UDPAddr).AddrPort()
			started := time.Now()
			_, err = Discover(ctx, conn, []netip.AddrPort{serverAddr})
			elapsed := time.Since(started)
			require.Error(t, err)
			require.ErrorIs(t, err, context.Canceled)
			require.Less(t, elapsed, testCase.maxElapsed,
				fmt.Sprintf("Discover blocked %v after cancellation interleaved with the next attempt deadline", elapsed))
		})
	}
}

func TestPunchPacketRoundTripAndValidation(t *testing.T) {
	metadata, err := GeneratePunchMetadata()
	require.NoError(t, err)
	for _, packetType := range []byte{PunchHello, PunchAck} {
		wire, err := EncodePunchPacket(packetType, metadata)
		require.NoError(t, err)
		require.LessOrEqual(t, len(wire), saltLength+minBodySize+maxPadding)
		decodedType, err := DecodePunchPacket(wire, metadata)
		require.NoError(t, err)
		require.Equal(t, packetType, decodedType)
	}
	wire, err := EncodePunchPacket(PunchHello, metadata)
	require.NoError(t, err)
	_, err = DecodePunchPacket(wire[:minPacketLen-1], metadata)
	require.Error(t, err)
	_, err = DecodePunchPacket(make([]byte, saltLength+minBodySize+maxPadding+1), metadata)
	require.Error(t, err)
	badType := append([]byte(nil), wire...)
	// Let the normal decoder reject a flipped ciphertext body via magic/nonce.
	badType[saltLength] ^= 0xff
	_, err = DecodePunchPacket(badType, metadata)
	require.Error(t, err)
	other, err := GeneratePunchMetadata()
	require.NoError(t, err)
	_, err = DecodePunchPacket(wire, other)
	require.Error(t, err)
}

func TestCandidatePunchAddrsFiltersAndExpansionBound(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.10")
	peer := []netip.AddrPort{
		{}, // invalid
		netip.AddrPortFrom(ip, 0),
		netip.AddrPortFrom(ip, 5000),
		netip.AddrPortFrom(ip, 5000), // duplicate
		netip.AddrPortFrom(ip, 5001),
		netip.AddrPortFrom(ip, 5002),
	}
	candidates := candidatePunchAddrs(peer)
	seen := make(map[netip.AddrPort]bool)
	for _, candidate := range candidates {
		require.True(t, candidate.IsValid())
		require.NotZero(t, candidate.Port())
		require.False(t, seen[candidate], "duplicate candidate %v", candidate)
		seen[candidate] = true
	}
	require.LessOrEqual(t, len(candidates), 3+symmetricNATMaxPortsPerHost,
		"symmetric NAT expansion must stay bounded per host")
	require.Contains(t, seen, netip.AddrPortFrom(ip, 5000))
	require.Contains(t, seen, netip.AddrPortFrom(ip, 5001))
	require.Contains(t, seen, netip.AddrPortFrom(ip, 5002))
	require.Contains(t, seen, netip.AddrPortFrom(ip, 5006))
}
