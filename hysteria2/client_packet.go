package hysteria2

import (
	"encoding/binary"

	"github.com/sagernet/sing-quic/internal/packetdispatch"
	E "github.com/sagernet/sing/common/exceptions"
)

// beforeHandleMessage is nil in production. Deterministic ordering tests use
// it to inject per-datagram processing latency before handleMessage.
var beforeHandleMessage func([]byte)

func (c *Client) loopMessages(conn *clientQUICConnection) {
	handle := func(data []byte) error {
		if beforeHandleMessage != nil {
			beforeHandleMessage(data)
		}
		return c.handleMessage(conn, data)
	}
	dispatcher := packetdispatch.New(packetdispatch.DefaultQueueLimit, handle, conn.closeWithError)
	defer func() {
		dispatcher.Close()
		dispatcher.Wait()
	}()
	for {
		message, err := conn.quicConn.ReceiveDatagram(c.ctx)
		if err != nil {
			dispatcher.Close()
			conn.closeWithError(E.Cause(err, "receive message"))
			return
		}
		if len(message) < 4 {
			if hErr := handle(message); hErr != nil {
				dispatcher.Close()
				conn.closeWithError(E.Cause(hErr, "handle message"))
				return
			}
			continue
		}
		dispatcher.Enqueue(uint64(binary.BigEndian.Uint32(message[:4])), message)
	}
}

func (c *Client) handleMessage(conn *clientQUICConnection, data []byte) error {
	message := allocMessage()
	err := decodeUDPMessage(message, data)
	if err != nil {
		message.releaseMessage()
		return E.Cause(err, "decode UDP message")
	}
	conn.handleUDPMessage(message)
	return nil
}

func (c *clientQUICConnection) handleUDPMessage(message *udpMessage) {
	c.access.RLock()
	udpConn, loaded := c.udpConnMap[message.sessionID]
	c.access.RUnlock()
	if !loaded {
		message.releaseMessage()
		return
	}
	select {
	case <-udpConn.ctx.Done():
		message.releaseMessage()
		return
	default:
	}
	udpConn.inputPacket(message)
}
