package tuic

import (
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/stretchr/testify/require"
)

func newR12PendingSession(ttl time.Duration) *serverSession[int] {
	return &serverSession[int]{
		connDone:        make(chan struct{}),
		udpConnMap:      make(map[uint16]*udpPacketConn),
		pendingMessages: make(map[uint16][]*udpMessage),
		pendingExpires:  make(map[uint16]time.Time),
		pendingBudget:   newUDPFragmentBudget(maxPendingTUICBytesPerConnection, maxPendingTUICFragmentsPerConnection, 0),
		pendingTTL:      ttl,
	}
}

func r12TUICPendingMessage(sessionID uint16, payload []byte) *udpMessage {
	message := allocMessage()
	message.sessionID = sessionID
	message.packetID = 1
	message.fragmentID = 1
	message.fragmentTotal = 2
	message.data = buf.As(payload)
	return message
}

func TestRound12TUICPendingCacheConnectionLimits(t *testing.T) {
	session := newR12PendingSession(time.Minute)
	messages := make([]*udpMessage, 0, 2500)
	for i := 0; i < 2500; i++ {
		message := r12TUICPendingMessage(uint16(i), make([]byte, 512))
		messages = append(messages, message)
		session.handleUDPMessage(message, false)
		session.pendingAccess.Lock()
		pendingBytes := session.pendingBytes
		pendingFragments := session.pendingFragments
		session.pendingAccess.Unlock()
		bytesUsed, fragments, _ := session.pendingBudget.usage()
		require.Equal(t, pendingBytes, bytesUsed)
		require.Equal(t, pendingFragments, fragments)
		require.LessOrEqual(t, pendingBytes, maxPendingTUICBytesPerConnection)
		require.LessOrEqual(t, pendingFragments, maxPendingTUICFragmentsPerConnection)
	}
	session.pendingAccess.Lock()
	require.Equal(t, maxPendingTUICFragmentsPerConnection, session.pendingFragments)
	require.Equal(t, maxPendingTUICBytesPerConnection, session.pendingBytes)
	session.pendingAccess.Unlock()
	bytesUsed, fragments, _ := session.pendingBudget.usage()
	require.Equal(t, maxPendingTUICBytesPerConnection, bytesUsed)
	require.Equal(t, maxPendingTUICFragmentsPerConnection, fragments)
	released := 0
	for _, message := range messages {
		if !message.referenced {
			released++
		}
	}
	require.Equal(t, 2500-maxPendingTUICFragmentsPerConnection, released)

	session.pendingAccess.Lock()
	session.clearPendingLocked()
	session.pendingAccess.Unlock()
	session.pendingAccess.Lock()
	require.Zero(t, session.pendingBytes)
	require.Zero(t, session.pendingFragments)
	require.Empty(t, session.pendingMessages)
	session.pendingAccess.Unlock()
	bytesUsed, fragments, _ = session.pendingBudget.usage()
	require.Zero(t, bytesUsed)
	require.Zero(t, fragments)
	for _, message := range messages {
		require.False(t, message.referenced)
	}
}

func TestRound12TUICPendingCacheSessionLimits(t *testing.T) {
	session := newR12PendingSession(time.Minute)
	fragmentMessages := make([]*udpMessage, 0, 300)
	for i := 0; i < 300; i++ {
		message := r12TUICPendingMessage(7, make([]byte, 1))
		fragmentMessages = append(fragmentMessages, message)
		session.handleUDPMessage(message, false)
	}
	session.pendingAccess.Lock()
	require.Len(t, session.pendingMessages[7], maxPendingTUICFragmentsPerSession)
	require.Equal(t, maxPendingTUICFragmentsPerSession, session.pendingFragments)
	session.pendingAccess.Unlock()
	for i := 0; i < maxPendingTUICFragmentsPerSession; i++ {
		require.True(t, fragmentMessages[i].referenced)
	}
	for i := maxPendingTUICFragmentsPerSession; i < 300; i++ {
		require.False(t, fragmentMessages[i].referenced)
	}

	byteSession := newR12PendingSession(time.Minute)
	byteMessages := make([]*udpMessage, 0, 70)
	for i := 0; i < 70; i++ {
		message := r12TUICPendingMessage(8, make([]byte, 4096))
		byteMessages = append(byteMessages, message)
		byteSession.handleUDPMessage(message, false)
	}
	byteSession.pendingAccess.Lock()
	require.Len(t, byteSession.pendingMessages[8], maxPendingTUICBytesPerSession/4096)
	require.Equal(t, maxPendingTUICBytesPerSession, byteSession.pendingBytes)
	require.Equal(t, maxPendingTUICBytesPerSession/4096, byteSession.pendingFragments)
	byteSession.pendingAccess.Unlock()
	for i := 0; i < maxPendingTUICBytesPerSession/4096; i++ {
		require.True(t, byteMessages[i].referenced)
	}
	for i := maxPendingTUICBytesPerSession / 4096; i < 70; i++ {
		require.False(t, byteMessages[i].referenced)
	}
	byteSession.pendingAccess.Lock()
	byteSession.clearPendingLocked()
	byteSession.pendingAccess.Unlock()
	require.False(t, byteMessages[0].referenced)
	session.pendingAccess.Lock()
	session.clearPendingLocked()
	session.pendingAccess.Unlock()
}

func TestRound12TUICPendingCacheProactiveTTL(t *testing.T) {
	session := newR12PendingSession(50 * time.Millisecond)
	message := r12TUICPendingMessage(9, []byte("orphan"))
	session.handleUDPMessage(message, false)
	session.pendingAccess.Lock()
	require.Equal(t, 1, session.pendingFragments)
	session.pendingAccess.Unlock()
	require.Eventually(t, func() bool {
		session.pendingAccess.Lock()
		defer session.pendingAccess.Unlock()
		return session.pendingFragments == 0 && len(session.pendingMessages) == 0
	}, 2*time.Second, 10*time.Millisecond,
		"orphan fragment must expire without a new datagram")
	session.pendingAccess.Lock()
	require.False(t, message.referenced)
	session.pendingAccess.Unlock()
	bytesUsed, fragments, _ := session.pendingBudget.usage()
	require.Zero(t, bytesUsed)
	require.Zero(t, fragments)
}
