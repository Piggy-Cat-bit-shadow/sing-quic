package hysteria2

import (
	"context"
	"runtime"
	"sync"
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

func TestHysteria2ConcurrentFirstUDPMessageCreatesOneSession(t *testing.T) {
	previousProcs := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(previousProcs)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	session := &serverSession[int]{udpConnMap: make(map[uint32]*udpPacketConn)}
	var createCalls atomic.Int32
	create := func() *udpPacketConn {
		createCalls.Add(1)
		runtime.Gosched()
		return &udpPacketConn{ctx: ctx}
	}
	const workers = 16
	start := make(chan struct{})
	results := make(chan *udpPacketConn, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			conn, _ := session.getOrCreateUDPSession(7, create)
			results <- conn
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	first := <-results
	for conn := range results {
		require.Same(t, first, conn, "all concurrent first packets must share one session")
	}
	require.EqualValues(t, 1, createCalls.Load(),
		"concurrent first UDP packets must not each create a handler")
	require.Len(t, session.udpConnMap, 1)
	require.Same(t, first, session.udpConnMap[7])
}

func TestHysteria2ClosedConnectionDoesNotCreateNewUDPSession(t *testing.T) {
	connDone := make(chan struct{})
	close(connDone)
	session := &serverSession[int]{
		connDone:   connDone,
		udpConnMap: make(map[uint32]*udpPacketConn),
	}
	created := false
	udpConn, isNew := session.getOrCreateUDPSession(1, func() *udpPacketConn {
		created = true
		return &udpPacketConn{ctx: context.Background()}
	})
	require.Nil(t, udpConn)
	require.False(t, isNew)
	require.False(t, created, "a datagram racing connection close must not spawn a new session handler")
	require.Empty(t, session.udpConnMap)
}

func TestHysteria2ClientSessionMapReturnsToEmpty(t *testing.T) {
	closeIdle := atomic.Bool{}
	conn := &clientQUICConnection{
		udpConnMap: make(map[uint32]*udpPacketConn),
		closeIdle:  &closeIdle,
	}
	for i := 0; i < 4096; i++ {
		id := uint32(i)
		packetConn := &udpPacketConn{}
		conn.access.Lock()
		conn.udpConnMap[id] = packetConn
		conn.access.Unlock()
		conn.releaseUDPSession(id, packetConn)
	}
	require.Empty(t, conn.udpConnMap,
		"closing every session must return the connection map to empty")
}
