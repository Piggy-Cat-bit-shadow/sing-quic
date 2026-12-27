package tuic

import (
	"encoding/binary"
	"io"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-quic/internal/packetdispatch"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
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
		if len(message) >= 4 && message[0] == Version && message[1] == CommandPacket {
			dispatcher.Enqueue(uint64(binary.BigEndian.Uint16(message[2:4])), message)
			continue
		}
		if hErr := handle(message); hErr != nil {
			dispatcher.Close()
			conn.closeWithError(E.Cause(hErr, "handle message"))
			return
		}
	}
}

func (c *Client) handleMessage(conn *clientQUICConnection, data []byte) error {
	if len(data) < 2 {
		return E.New("invalid message")
	}
	if data[0] != Version {
		return E.New("unknown version ", data[0])
	}
	switch data[1] {
	case CommandPacket:
		message := allocMessage()
		err := decodeUDPMessage(message, data[2:])
		if err != nil {
			message.releaseMessage()
			return E.Cause(err, "decode UDP message")
		}
		conn.handleUDPMessage(message)
		return nil
	case CommandHeartbeat:
		return nil
	default:
		return E.New("unknown command ", data[0])
	}
}

func (c *Client) loopUniStreams(conn *clientQUICConnection) {
	for {
		stream, err := conn.quicConn.AcceptUniStream(c.ctx)
		if err != nil {
			conn.closeWithError(E.Cause(err, "handle uni stream"))
			return
		}
		go func() {
			hErr := c.handleUniStream(conn, stream)
			if hErr != nil {
				conn.closeWithError(hErr)
			}
		}()
	}
}

func (c *Client) handleUniStream(conn *clientQUICConnection, stream *quic.ReceiveStream) error {
	defer stream.CancelRead(0)
	buffer := buf.NewPacket()
	defer buffer.Release()
	_, err := buffer.ReadAtLeastFrom(stream, 2)
	if err != nil {
		return err
	}
	version, _ := buffer.ReadByte()
	if version != Version {
		return E.New("unknown version ", version)
	}
	command, _ := buffer.ReadByte()
	if command != CommandPacket {
		return E.New("unknown command ", command)
	}
	reader := io.MultiReader(bufio.NewCachedReader(stream, buffer), stream)
	message := allocMessage()
	err = readUDPMessage(message, reader)
	if err != nil {
		message.releaseMessage()
		return err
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
