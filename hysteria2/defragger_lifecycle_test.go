package hysteria2

import (
	"testing"

	"github.com/sagernet/sing/common/buf"
	"github.com/stretchr/testify/require"
)

func newHysteria2Fragment(sessionID uint32, packetID uint16, id, total uint8, destination, payload string) *udpMessage {
	m := allocMessage()
	m.sessionID = sessionID
	m.packetID = packetID
	m.fragmentID = id
	m.fragmentTotal = total
	m.destination = destination
	m.data = buf.As([]byte(payload))
	return m
}

func TestHysteria2UDPDefraggerOutOfOrderAndReuse(t *testing.T) {
	d := newUDPDefragger()
	require.Nil(t, d.feed(newHysteria2Fragment(9, 7, 2, 3, "example.com:443", "cc")))
	require.Nil(t, d.feed(newHysteria2Fragment(9, 7, 0, 3, "example.com:443", "aa")))
	require.Nil(t, d.feed(newHysteria2Fragment(9, 7, 0, 3, "example.com:443", "duplicate")))
	assembled := d.feed(newHysteria2Fragment(9, 7, 1, 3, "example.com:443", "bb"))
	require.NotNil(t, assembled)
	require.Equal(t, uint32(9), assembled.sessionID)
	require.Equal(t, uint16(7), assembled.packetID)
	require.Equal(t, "example.com:443", assembled.destination)
	require.Equal(t, "aabbcc", string(assembled.data.Bytes()))
	assembled.releaseMessage()

	// The completed entry must not keep stale slots that poison the next message
	// with the same packet ID (uint16 packet IDs are reused).
	require.Nil(t, d.feed(newHysteria2Fragment(9, 7, 1, 2, "example.org:53", "22")))
	next := d.feed(newHysteria2Fragment(9, 7, 0, 2, "example.org:53", "11"))
	require.NotNil(t, next)
	require.Equal(t, "1122", string(next.data.Bytes()))
	require.Equal(t, "example.org:53", next.destination)
	next.releaseMessage()
}

func TestHysteria2UDPDefraggerRejectsInvalidAndMismatchedFragments(t *testing.T) {
	d := newUDPDefragger()
	invalid := newHysteria2Fragment(1, 1, 2, 2, "a:1", "x")
	require.Nil(t, d.feed(invalid))
	require.False(t, invalid.referenced)

	require.Nil(t, d.feed(newHysteria2Fragment(1, 1, 0, 3, "a:1", "aa")))
	// A different total for the same packet ID resets the slot rather than
	// keeping the old fragment at the wrong index.
	require.Nil(t, d.feed(newHysteria2Fragment(1, 1, 1, 2, "a:1", "bb")))
	assembled := d.feed(newHysteria2Fragment(1, 1, 0, 2, "a:1", "cc"))
	require.NotNil(t, assembled)
	require.Equal(t, "ccbb", string(assembled.data.Bytes()))
	assembled.releaseMessage()

	// fragmentTotal <= 1 is passed through without defragmentation.
	whole := newHysteria2Fragment(2, 2, 0, 1, "b:2", "whole")
	require.Same(t, whole, d.feed(whole))
	whole.releaseMessage()
}

func TestHysteria2FragmentationRejectsUint8Overflow(t *testing.T) {
	message := allocMessage()
	message.packetID = 1
	message.fragmentTotal = 1
	message.destination = "example.com:53"
	message.data = buf.As(make([]byte, 4096))
	headerSize := message.headerSize()
	require.Nil(t, fragUDPMessage(message, headerSize+16),
		"a 4096-byte payload needs 256 fragments at udpMTU=16, which uint8 cannot encode")
	fragments := fragUDPMessage(message, headerSize+17)
	require.Len(t, fragments, 241)
	require.Equal(t, uint8(241), fragments[0].fragmentTotal)
	require.Equal(t, uint8(240), fragments[240].fragmentID)
	releaseMessages(fragments)
	message.releaseMessage()

	var conn udpPacketConn
	require.Error(t, conn.writePackets(nil), "nil fragment list must not look like success")
}
