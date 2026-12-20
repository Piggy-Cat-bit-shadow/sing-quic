package tuic

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/stretchr/testify/require"
)

func tuicDefraggerEntries(conn *udpPacketConn) int {
	count := 0
	conn.defragger.packetMap.Range(func(uint16, *packetItem) { count++ })
	return count
}

func TestTUICUDPMessageConnCloseReclaimsQueuedAndFragmentState(t *testing.T) {
	destroyed := 0
	conn := newUDPPacketConn(context.Background(), nil, false, true, func() { destroyed++ })
	destination := M.ParseSocksaddr("example.com:53")
	queued := make([]*udpMessage, 0, 4)
	for i := 0; i < 4; i++ {
		message := allocMessage()
		message.packetID = uint16(i)
		message.fragmentTotal = 1
		message.destination = destination
		message.data = buf.As([]byte("queued"))
		queued = append(queued, message)
		conn.inputPacket(message)
	}
	fragments := make([]*udpMessage, 0, 2)
	for i := 0; i < 2; i++ {
		message := allocMessage()
		message.packetID = uint16(100 + i)
		message.fragmentTotal = 2
		message.fragmentID = 0
		message.destination = destination
		message.data = buf.As([]byte("part"))
		fragments = append(fragments, message)
		conn.inputPacket(message)
	}
	require.Len(t, conn.data, 4)
	require.Equal(t, 2, tuicDefraggerEntries(conn))

	require.NoError(t, conn.SetReadDeadline(time.Now().Add(50*time.Millisecond)))
	conn.closeWithError(errors.New("closed by connection"))
	require.Empty(t, conn.data, "queued datagrams must be drained on connection close")
	require.Zero(t, tuicDefraggerEntries(conn), "partial fragments must be dropped on connection close")
	for _, message := range queued {
		require.False(t, message.referenced, "queued message must be released")
	}
	for _, message := range fragments {
		require.False(t, message.referenced, "partial fragment message must be released")
	}
	time.Sleep(80 * time.Millisecond)
	select {
	case <-conn.readDeadline.Wait():
		t.Fatal("read deadline timer survived connection close")
	default:
	}

	late := allocMessage()
	late.fragmentTotal = 1
	late.data = buf.As([]byte("late"))
	conn.inputPacket(late)
	require.False(t, late.referenced, "message arriving after close must be released")
	require.Empty(t, conn.data)
	require.Zero(t, destroyed, "connection-close path must not call onDestroy")

	require.NoError(t, conn.Close())
	require.Equal(t, 1, destroyed)
	require.NoError(t, conn.Close())
	require.Equal(t, 1, destroyed)
}

func TestTUICManyUDPMessageConnsReclaimState(t *testing.T) {
	const total = 200
	destroyed := 0
	destination := M.ParseSocksaddr("example.com:53")
	for i := 0; i < total; i++ {
		conn := newUDPPacketConn(context.Background(), nil, false, true, func() { destroyed++ })
		messages := make([]*udpMessage, 0, 6)
		for j := 0; j < 4; j++ {
			message := allocMessage()
			message.packetID = uint16(j)
			message.fragmentTotal = 1
			message.destination = destination
			message.data = buf.As([]byte("queued"))
			messages = append(messages, message)
			conn.inputPacket(message)
		}
		for j := 0; j < 2; j++ {
			message := allocMessage()
			message.packetID = uint16(100 + j)
			message.fragmentTotal = 2
			message.fragmentID = 0
			message.destination = destination
			message.data = buf.As([]byte("part"))
			messages = append(messages, message)
			conn.inputPacket(message)
		}
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(time.Hour)))
		conn.closeWithError(errors.New("stress close"))
		require.Empty(t, conn.data)
		require.Zero(t, tuicDefraggerEntries(conn))
		for _, message := range messages {
			require.False(t, message.referenced)
		}
		require.NoError(t, conn.Close())
		require.Equal(t, i+1, destroyed)
	}
}
