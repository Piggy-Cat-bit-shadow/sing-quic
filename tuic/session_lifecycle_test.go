package tuic

import (
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

// TUIC's UDP session IDs are 16-bit and are reused after wrap. A stale
// session's cleanup closure must not delete a newer session that now owns the
// same map key.
func TestTUICStaleSessionCleanupDoesNotDeleteReplacement(t *testing.T) {
	closeIdle := atomic.Bool{}
	stale := &udpPacketConn{}
	replacement := &udpPacketConn{}
	conn := &clientQUICConnection{
		udpConnMap: map[uint16]*udpPacketConn{0xFFFF: replacement},
		closeIdle:  &closeIdle,
	}
	conn.releaseUDPSession(0xFFFF, stale)
	require.Same(t, replacement, conn.udpConnMap[0xFFFF],
		"stale session cleanup must not delete a replacement session with the same ID")
}

func TestTUICRemoveUDPSessionOnlyRemovesExactOwner(t *testing.T) {
	oldConn := &udpPacketConn{}
	newConn := &udpPacketConn{}
	session := &serverSession[int]{udpConnMap: map[uint16]*udpPacketConn{7: newConn}}
	session.removeUDPSession(7, oldConn)
	require.Same(t, newConn, session.udpConnMap[7],
		"a late close or dissociate from the old session must leave the replacement in the map")
	session.removeUDPSession(7, newConn)
	require.NotContains(t, session.udpConnMap, uint16(7),
		"the owning session still removes itself normally")
}
