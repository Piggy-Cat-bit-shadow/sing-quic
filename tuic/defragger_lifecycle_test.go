package tuic

import (
	"testing"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/stretchr/testify/require"
)

func newTUICFragment(sessionID, packetID uint16, id, total uint8, destination M.Socksaddr, payload string) *udpMessage {
	m := allocMessage()
	m.sessionID = sessionID
	m.packetID = packetID
	m.fragmentID = id
	m.fragmentTotal = total
	m.destination = destination
	m.data = buf.As([]byte(payload))
	return m
}

func TestTUICUDPMessageDefraggerOutOfOrderAndReuse(t *testing.T) {
	d := newUDPDefragger()
	destination := M.ParseSocksaddr("example.com:443")
	require.Nil(t, d.feed(newTUICFragment(9, 7, 2, 3, destination, "cc")))
	require.Nil(t, d.feed(newTUICFragment(9, 7, 0, 3, destination, "aa")))
	require.Nil(t, d.feed(newTUICFragment(9, 7, 0, 3, destination, "duplicate")))
	assembled := d.feed(newTUICFragment(9, 7, 1, 3, destination, "bb"))
	require.NotNil(t, assembled)
	require.Equal(t, uint16(9), assembled.sessionID)
	require.Equal(t, uint16(7), assembled.packetID)
	require.Equal(t, destination, assembled.destination)
	require.Equal(t, "aabbcc", string(assembled.data.Bytes()))
	assembled.releaseMessage()

	require.Nil(t, d.feed(newTUICFragment(9, 7, 1, 2, destination, "22")))
	next := d.feed(newTUICFragment(9, 7, 0, 2, destination, "11"))
	require.NotNil(t, next)
	require.Equal(t, "1122", string(next.data.Bytes()))
	next.releaseMessage()
}

func TestTUICUDPMessageDefraggerRejectsInvalidAndMismatchedFragments(t *testing.T) {
	d := newUDPDefragger()
	destination := M.ParseSocksaddr("example.com:443")
	invalid := newTUICFragment(1, 1, 2, 2, destination, "x")
	require.Nil(t, d.feed(invalid))
	require.False(t, invalid.referenced)

	require.Nil(t, d.feed(newTUICFragment(1, 1, 0, 3, destination, "aa")))
	require.Nil(t, d.feed(newTUICFragment(1, 1, 1, 2, destination, "bb")))
	assembled := d.feed(newTUICFragment(1, 1, 0, 2, destination, "cc"))
	require.NotNil(t, assembled)
	require.Equal(t, "ccbb", string(assembled.data.Bytes()))
	assembled.releaseMessage()

	whole := newTUICFragment(2, 2, 0, 1, destination, "whole")
	require.Same(t, whole, d.feed(whole))
	whole.releaseMessage()
}
