package tuic

import (
	"context"
	"runtime"
	"sync"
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

func TestTUICConcurrentFirstUDPMessageCreatesOneSession(t *testing.T) {
	previousProcs := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(previousProcs)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	session := &serverSession[int]{udpConnMap: make(map[uint16]*udpPacketConn)}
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

func TestTUICClientUDPSessionIDAllocationSkipsInUse(t *testing.T) {
	conn := &clientQUICConnection{
		udpConnMap: map[uint16]*udpPacketConn{
			0xFFFF: {},
			0:      {},
			1:      {},
		},
		udpSessionID: 0xFFFF,
	}
	id, ok := conn.allocateUDPSessionIDLocked()
	require.True(t, ok)
	require.Equal(t, uint16(2), id,
		"wrapping allocation must skip IDs that are still owned by live sessions")

	full := &clientQUICConnection{udpConnMap: make(map[uint16]*udpPacketConn)}
	for i := 0; i < 1<<16; i++ {
		full.udpConnMap[uint16(i)] = &udpPacketConn{}
	}
	_, ok = full.allocateUDPSessionIDLocked()
	require.False(t, ok, "a full 16-bit session table must fail instead of overwriting a live session")
}

func TestTUICClosedConnectionDoesNotCreateNewUDPSession(t *testing.T) {
	connDone := make(chan struct{})
	close(connDone)
	session := &serverSession[int]{
		connDone:   connDone,
		udpConnMap: make(map[uint16]*udpPacketConn),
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

func TestTUICClientSessionMapReturnsToEmptyAcrossIDWrap(t *testing.T) {
	closeIdle := atomic.Bool{}
	conn := &clientQUICConnection{
		udpConnMap: make(map[uint16]*udpPacketConn),
		closeIdle:  &closeIdle,
	}
	for i := 0; i < 1<<16+1024; i++ {
		conn.access.Lock()
		id, allocated := conn.allocateUDPSessionIDLocked()
		require.True(t, allocated)
		packetConn := &udpPacketConn{}
		conn.udpConnMap[id] = packetConn
		conn.access.Unlock()
		conn.releaseUDPSession(id, packetConn)
	}
	require.Empty(t, conn.udpConnMap,
		"closing every session must return the 16-bit map to empty across ID wrap")
}
