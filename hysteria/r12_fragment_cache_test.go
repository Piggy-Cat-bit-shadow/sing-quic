package hysteria

import (
	"bytes"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/stretchr/testify/require"
)

func r12HysteriaFragment(packetID uint16, fragmentID, fragmentTotal uint8, payload []byte) *udpMessage {
	message := allocMessage()
	message.packetID = packetID
	message.fragmentID = fragmentID
	message.fragmentTotal = fragmentTotal
	message.host = "127.0.0.1"
	message.port = 5353
	message.data = buf.As(payload)
	return message
}

func TestRound12HysteriaDefraggerSessionCapacityEvictsAndReleases(t *testing.T) {
	defragger := newUDPDefragger()
	total := maxUDPDefragPacketsPerSession + 8
	messages := make([]*udpMessage, total)
	for i := 0; i < total; i++ {
		messages[i] = r12HysteriaFragment(uint16(i), 1, 2, []byte{byte(i)})
		require.Nil(t, defragger.feed(messages[i]))
		if i >= maxUDPDefragPacketsPerSession {
			require.False(t, messages[i-maxUDPDefragPacketsPerSession].referenced,
				"evicted old message %d must be released", i-maxUDPDefragPacketsPerSession)
		}
	}
	require.Equal(t, maxUDPDefragPacketsPerSession, defragger.entryCount())
	bytesUsed, fragments, entries := defragger.sessionBudget.usage()
	require.Equal(t, defragger.entryCount(), entries)
	require.Equal(t, defragger.entryCount(), fragments)
	require.Equal(t, defragger.entryCount(), bytesUsed)

	defragger.clear()
	require.Zero(t, defragger.entryCount())
	bytesUsed, fragments, entries = defragger.sessionBudget.usage()
	require.Zero(t, bytesUsed)
	require.Zero(t, fragments)
	require.Zero(t, entries)
	require.False(t, messages[total-1].referenced)
}

func TestRound12HysteriaDefraggerSessionByteLimitEvictsOldest(t *testing.T) {
	defragger := newUDPDefragger()
	defragger.sessionBudget = newUDPFragmentBudget(8192, 1024, 64)
	first := r12HysteriaFragment(0, 1, 2, make([]byte, 4096))
	second := r12HysteriaFragment(1, 1, 2, make([]byte, 4096))
	third := r12HysteriaFragment(2, 1, 2, make([]byte, 4096))
	require.Nil(t, defragger.feed(first))
	require.Nil(t, defragger.feed(second))
	require.Nil(t, defragger.feed(third))
	require.False(t, first.referenced)
	require.True(t, second.referenced)
	require.True(t, third.referenced)
	bytesUsed, fragments, entries := defragger.sessionBudget.usage()
	require.Equal(t, 2, entries)
	require.Equal(t, 2, fragments)
	require.Equal(t, 8192, bytesUsed)
	defragger.clear()
}

func TestRound12HysteriaDefraggerDatagramLimitAndReorder(t *testing.T) {
	defragger := newUDPDefragger()
	tail := r12HysteriaFragment(11, 1, 2, bytes.Repeat([]byte{0x22}, 40000))
	head := r12HysteriaFragment(11, 0, 2, bytes.Repeat([]byte{0x11}, 30000))
	require.Nil(t, defragger.feed(tail))
	require.Nil(t, defragger.feed(head), "reassembled datagram above 0xffff must be dropped")
	require.False(t, tail.referenced)
	require.False(t, head.referenced)
	bytesUsed, fragments, entries := defragger.sessionBudget.usage()
	require.Zero(t, bytesUsed)
	require.Zero(t, fragments)
	require.Zero(t, entries)

	// Legitimate out-of-order reassembly under the limit must still complete.
	tail = r12HysteriaFragment(12, 1, 2, bytes.Repeat([]byte{0x44}, 30000))
	head = r12HysteriaFragment(12, 0, 2, bytes.Repeat([]byte{0x33}, 30000))
	require.Nil(t, defragger.feed(tail))
	complete := defragger.feed(head)
	require.NotNil(t, complete)
	require.Len(t, complete.data.Bytes(), 60000)
	require.Equal(t, "127.0.0.1", complete.host)
	require.Equal(t, uint16(5353), complete.port)
	complete.releaseMessage()
	bytesUsed, fragments, entries = defragger.sessionBudget.usage()
	require.Zero(t, bytesUsed)
	require.Zero(t, fragments)
	require.Zero(t, entries)
}

func TestRound12HysteriaDefraggerProactiveTTLReleasesWithoutAccess(t *testing.T) {
	defragger := newUDPDefragger()
	defragger.ttl = 50 * time.Millisecond
	message := r12HysteriaFragment(21, 1, 2, []byte("partial"))
	require.Nil(t, defragger.feed(message))
	require.Equal(t, 1, defragger.entryCount())
	require.Eventually(t, func() bool { return defragger.entryCount() == 0 },
		2*time.Second, 10*time.Millisecond,
		"incomplete fragment must expire on its timer without another feed")
	defragger.access.Lock()
	released := !message.referenced
	defragger.access.Unlock()
	require.True(t, released)
	bytesUsed, fragments, entries := defragger.sessionBudget.usage()
	require.Zero(t, bytesUsed)
	require.Zero(t, fragments)
	require.Zero(t, entries)
}

func TestRound12HysteriaConnectionFragmentBudgetIsSharedAcrossSessions(t *testing.T) {
	budget := newUDPConnectionFragmentBudget()
	defraggers := make([]*udpDefragger, 0, 128)
	released := 0
	for i := 0; i < 128; i++ {
		defragger := newUDPDefragger()
		defragger.setConnectionBudget(budget)
		defraggers = append(defraggers, defragger)
		message := r12HysteriaFragment(1, 1, 2, make([]byte, 50000))
		require.Nil(t, defragger.feed(message))
		if !message.referenced {
			released++
		}
		bytesUsed, fragments, entries := budget.usage()
		require.LessOrEqual(t, bytesUsed, maxUDPDefragBytesPerConnection)
		require.LessOrEqual(t, fragments, maxUDPDefragFragmentsPerConnection)
		require.LessOrEqual(t, entries, maxUDPDefragPacketsPerConnection)
	}
	require.Equal(t, 128-(maxUDPDefragBytesPerConnection/50000), released)
	bytesUsed, fragments, entries := budget.usage()
	require.Equal(t, maxUDPDefragBytesPerConnection/50000, entries)
	require.Equal(t, maxUDPDefragBytesPerConnection/50000, fragments)
	require.Equal(t, (maxUDPDefragBytesPerConnection/50000)*50000, bytesUsed)
	for _, defragger := range defraggers {
		defragger.clear()
	}
	bytesUsed, fragments, entries = budget.usage()
	require.Zero(t, bytesUsed)
	require.Zero(t, fragments)
	require.Zero(t, entries)
}
