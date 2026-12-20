package realm

import (
	"context"
	"net"
	"net/netip"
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
