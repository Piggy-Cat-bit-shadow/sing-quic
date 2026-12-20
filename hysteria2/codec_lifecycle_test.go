package hysteria2

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func encodeGeckoDatagrams(t *testing.T, codec *GeckoCodec, payload []byte) [][]byte {
	t.Helper()
	var datagrams [][]byte
	err := codec.Encode(payload, func(datagram []byte) error {
		datagrams = append(datagrams, append([]byte(nil), datagram...))
		return nil
	})
	require.NoError(t, err)
	return datagrams
}

func TestSalamanderCodecRoundTripAndShortDatagrams(t *testing.T) {
	codec := NewSalamanderCodec([]byte("salamander-password"))
	for _, payload := range [][]byte{{0x01}, {0xc0, 0, 0, 0, 1}, bytes.Repeat([]byte{0x5a}, 1452)} {
		var wire []byte
		err := codec.Encode(payload, func(datagram []byte) error {
			wire = append([]byte(nil), datagram...)
			return nil
		})
		require.NoError(t, err)
		require.Greater(t, len(wire), salamanderSaltLen)
		decoded, ok := codec.Decode(wire, nil)
		require.True(t, ok)
		require.Equal(t, payload, decoded)
	}
	for size := 0; size <= salamanderSaltLen; size++ {
		_, ok := codec.Decode(make([]byte, size), nil)
		require.False(t, ok, "runt datagram %d must be rejected", size)
	}
}

func TestGeckoCodecRoundTripFragmentedOutOfOrder(t *testing.T) {
	codec := NewGeckoCodec([]byte("gecko-password"), 512, 1200)
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
	for _, payloadLen := range []int{64, 1299, 1452} {
		payload := make([]byte, payloadLen)
		for i := range payload {
			payload[i] = byte(i*31 + 7)
		}
		payload[0] = 0xc0 // long header: Gecko fragments
		datagrams := encodeGeckoDatagrams(t, codec, payload)
		require.GreaterOrEqual(t, len(datagrams), geckoMinChunks)
		require.LessOrEqual(t, len(datagrams), geckoMaxChunks)
		for _, datagram := range datagrams {
			require.LessOrEqual(t, len(datagram), 1200, "padded datagram exceeded configured max")
		}
		receiver := NewGeckoCodec([]byte("gecko-password"), 512, 1200)
		var decoded []byte
		var ok bool
		for i := len(datagrams) - 1; i >= 0; i-- {
			// The receive path hands Decode a slice with the read buffer's full capacity.
			buffer := make([]byte, len(datagrams[i]), geckoMaxOnWireSize)
			copy(buffer, datagrams[i])
			packet, decodedOK := receiver.Decode(buffer, addr)
			if i > 0 {
				require.False(t, decodedOK, "partial reassembly must not deliver a packet")
				continue
			}
			decoded, ok = packet, decodedOK
		}
		require.True(t, ok)
		require.Equal(t, payload, decoded)
		require.Empty(t, receiver.reassembly)
		require.Empty(t, receiver.perSource)
	}
}

func TestGeckoCodecPassThroughAndMalformedFragments(t *testing.T) {
	codec := NewGeckoCodec([]byte("gecko-password"), 512, 1200)
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
	plain := []byte{0x40, 1, 2, 3, 4}
	datagrams := encodeGeckoDatagrams(t, codec, plain)
	require.Len(t, datagrams, 1)
	decoded, ok := codec.Decode(datagrams[0], addr)
	require.True(t, ok)
	require.Equal(t, plain, decoded)

	envelope := func(frame []byte) []byte {
		var out []byte
		require.NoError(t, codec.salamander.Encode(frame, func(d []byte) error {
			out = append([]byte(nil), d...)
			return nil
		}))
		return out
	}
	for _, frame := range [][]byte{
		{geckoFragmentFlag},                      // shorter than the fragment header
		{geckoFragmentFlag, 1, 0, 0, 0},          // totalChunks below min
		{geckoFragmentFlag, 1, 0x09, 0, 0},       // totalChunks above max
		{geckoFragmentFlag, 1, 0x21, 0, 0},       // chunk index >= total
		{geckoFragmentFlag, 1, 0x12, 0x10, 0x00}, // padding past end
	} {
		_, ok := codec.Decode(envelope(frame), addr)
		require.False(t, ok, "malformed frame %x must be rejected", frame)
	}
	require.Empty(t, codec.reassembly)
}

func TestGeckoCodecReassemblyLimitsAndExpiry(t *testing.T) {
	codec := NewGeckoCodec([]byte("gecko-password"), 512, 1200)
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
	frame := func(msgID uint8) []byte {
		f := []byte{geckoFragmentFlag, msgID, 0x02, 0, 0, 'x'}
		var out []byte
		require.NoError(t, codec.salamander.Encode(f, func(d []byte) error {
			out = append([]byte(nil), d...)
			return nil
		}))
		return out
	}
	for i := 0; i < geckoMaxPerSource; i++ {
		_, ok := codec.Decode(frame(uint8(i)), addr)
		require.False(t, ok)
	}
	require.Len(t, codec.reassembly, geckoMaxPerSource)
	_, ok := codec.Decode(frame(geckoMaxPerSource), addr)
	require.False(t, ok)
	require.Len(t, codec.reassembly, geckoMaxPerSource, "per-source limit must bound reassembly state")

	for _, entry := range codec.reassembly {
		entry.deadline = time.Now().Add(-time.Second)
	}
	codec.lastSweep = time.Now().Add(-geckoReassemblyTTL)
	_, ok = codec.Decode(frame(0), addr)
	require.False(t, ok)
	require.Len(t, codec.reassembly, 1, "expired entries are swept before accepting a new fragment")
	require.Equal(t, 1, codec.perSource[addr.String()])
}
