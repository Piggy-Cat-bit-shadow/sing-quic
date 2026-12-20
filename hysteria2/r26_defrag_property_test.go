package hysteria2

import (
	"bytes"
	"math/rand"
	"testing"

	"github.com/sagernet/sing/common/buf"
)

func cloneR26Hysteria2Fragment(source *udpMessage) *udpMessage {
	clone := allocMessage()
	*clone = *source
	clone.data = buf.As(append([]byte(nil), source.data.Bytes()...))
	return clone
}

func TestRound26Hysteria2DefraggerPropertyReorderDuplicateLoss(t *testing.T) {
	rng := rand.New(rand.NewSource(0x26))
	defragger := newUDPDefragger()
	for iteration := 0; iteration < 200; iteration++ {
		count := 2 + rng.Intn(7)
		payload := make([]byte, count)
		_, _ = rng.Read(payload)
		fragments := make([]*udpMessage, count)
		for index := 0; index < count; index++ {
			fragment := allocMessage()
			fragment.sessionID = uint32(iteration + 1)
			fragment.packetID = uint16(iteration + 1)
			fragment.fragmentID = uint8(index)
			fragment.fragmentTotal = uint8(count)
			fragment.destination = "127.0.0.1:5353"
			fragment.data = buf.As([]byte{payload[index]})
			fragments[index] = fragment
		}
		permutation := rng.Perm(count)
		for position, index := range permutation {
			if position == count-1 {
				// A duplicate before the completing fragment must be ignored.
				if got := defragger.feed(cloneR26Hysteria2Fragment(fragments[permutation[0]])); got != nil {
					t.Fatalf("iteration %d: duplicate completed a packet", iteration)
				}
			}
			got := defragger.feed(fragments[index])
			if position < count-1 {
				if got != nil {
					t.Fatalf("iteration %d: completed after %d/%d fragments", iteration, position+1, count)
				}
				continue
			}
			if got == nil || !bytes.Equal(got.data.Bytes(), payload) || got.destination != "127.0.0.1:5353" {
				t.Fatalf("iteration %d: reordered reassembly mismatch", iteration)
			}
			got.releaseMessage()
		}
		// Dropping one fragment must never complete, regardless of arrival order.
		dropped := rng.Intn(count)
		for index := 0; index < count; index++ {
			if index == dropped {
				continue
			}
			fragment := allocMessage()
			fragment.sessionID = uint32(1000 + iteration)
			fragment.packetID = uint16(1000 + iteration)
			fragment.fragmentID = uint8(index)
			fragment.fragmentTotal = uint8(count)
			fragment.destination = "127.0.0.1:5353"
			fragment.data = buf.As([]byte{payload[index]})
			if got := defragger.feed(fragment); got != nil {
				t.Fatalf("iteration %d: packet completed with fragment %d dropped", iteration, dropped)
			}
		}
	}
}
