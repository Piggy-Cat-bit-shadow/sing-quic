package hysteria

import (
	"testing"

	"github.com/sagernet/sing/common/buf"
	"github.com/stretchr/testify/require"
)

func TestHysteriaFragmentationRejectsUint8Overflow(t *testing.T) {
	message := allocMessage()
	message.packetID = 1
	message.fragmentTotal = 1
	message.host = "example.com"
	message.port = 53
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
