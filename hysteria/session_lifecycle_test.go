package hysteria

import (
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHysteriaStaleSessionCleanupDoesNotDeleteReplacement(t *testing.T) {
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

func TestHysteriaRemoveUDPSessionOnlyRemovesExactOwner(t *testing.T) {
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

func TestHysteriaUpdateUsersConcurrentWithLookup(t *testing.T) {
	service := &Service[int]{userMap: map[string]int{"initial": 1}}
	var wg sync.WaitGroup
	stop := make(chan struct{})
	started := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		close(started)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			service.UpdateUsers([]int{i}, []string{"password"})
		}
	}()
	<-started
	for i := 0; i < 2000; i++ {
		_, _ = service.lookupUser("missing")
	}
	close(stop)
	wg.Wait()
}
