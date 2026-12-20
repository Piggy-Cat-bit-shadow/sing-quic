package hysteria2

import (
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

// A timed-out/closed UDP session's cleanup closure runs asynchronously from its
// handler. If its ID has already been reused for a replacement session, the
// stale cleanup must not delete the replacement from the connection map.
func TestHysteria2StaleSessionCleanupDoesNotDeleteReplacement(t *testing.T) {
	closeIdle := atomic.Bool{}
	stale := &udpPacketConn{}
	replacement := &udpPacketConn{}
	conn := &clientQUICConnection{
		udpConnMap: map[uint32]*udpPacketConn{0xFFFFFFFF: replacement},
		closeIdle:  &closeIdle,
	}
	conn.releaseUDPSession(0xFFFFFFFF, stale)
	require.Same(t, replacement, conn.udpConnMap[0xFFFFFFFF],
		"stale session cleanup must not delete a replacement session with the same ID")
}

func TestHysteria2RemoveUDPSessionOnlyRemovesExactOwner(t *testing.T) {
	oldConn := &udpPacketConn{}
	newConn := &udpPacketConn{}
	session := &serverSession[int]{udpConnMap: map[uint32]*udpPacketConn{7: newConn}}
	session.removeUDPSession(7, oldConn)
	require.Same(t, newConn, session.udpConnMap[7],
		"a late close from the old session must leave the replacement in the map")
	session.removeUDPSession(7, newConn)
	require.NotContains(t, session.udpConnMap, uint32(7),
		"the owning session still removes itself normally")
}
