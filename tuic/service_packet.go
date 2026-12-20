package tuic

import (
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/canceler"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

func (s *serverSession[U]) loopMessages() {
	select {
	case <-s.connDone:
		return
	case <-s.authDone:
	}
	for {
		message, err := s.quicConn.ReceiveDatagram(s.ctx)
		if err != nil {
			s.closeWithError(E.Cause(err, "receive message"))
			return
		}
		hErr := s.handleMessage(message)
		if hErr != nil {
			s.closeWithError(E.Cause(hErr, "handle message"))
			return
		}
	}
}

func (s *serverSession[U]) handleMessage(data []byte) error {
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
		s.handleUDPMessage(message, false)
		return nil
	case CommandHeartbeat:
		return nil
	default:
		return E.New("unknown command ", data[0])
	}
}

func (s *serverSession[U]) handleUDPMessage(message *udpMessage, udpStream bool) {
	sessionID := message.sessionID
	udpConn, created := s.getOrCreateUDPSession(sessionID, func() *udpPacketConn {
		var newConn *udpPacketConn
		newConn = newUDPPacketConn(auth.ContextWithUser(s.ctx, s.authUser), s.quicConn, udpStream, true, func() {
			s.removeUDPSession(sessionID, newConn)
		})
		newConn.sessionID = sessionID
		return newConn
	})
	if udpConn == nil {
		message.releaseMessage()
		return
	}
	if created {
		newCtx, wrappedConn := canceler.NewPacketConn(udpConn.ctx, udpConn, s.udpTimeout)
		go s.handler.NewPacketConnectionEx(newCtx, wrappedConn, M.SocksaddrFromNet(s.quicConn.RemoteAddr()).Unwrap(), message.destination, nil)
	}
	udpConn.inputPacket(message)
}

// getOrCreateUDPSession keeps the lookup and insertion in one locked section
// so concurrent first packets for one session ID cannot each create a handler
// and overwrite each other in the map.
func (s *serverSession[U]) getOrCreateUDPSession(sessionID uint16, create func() *udpPacketConn) (*udpPacketConn, bool) {
	s.udpAccess.Lock()
	defer s.udpAccess.Unlock()
	if s.connDone != nil {
		select {
		case <-s.connDone:
			return nil, false
		default:
		}
	}
	udpConn, loaded := s.udpConnMap[sessionID]
	if loaded && !common.Done(udpConn.ctx) {
		return udpConn, false
	}
	newConn := create()
	s.udpConnMap[sessionID] = newConn
	return newConn, true
}

// removeUDPSession deletes only the exact packet connection that registered
// this cleanup. TUIC's 16-bit session IDs are reused; a late onDestroy from an
// old session must not erase the replacement session that now owns the key.
func (s *serverSession[U]) removeUDPSession(sessionID uint16, expected *udpPacketConn) {
	s.udpAccess.Lock()
	if s.udpConnMap[sessionID] == expected {
		delete(s.udpConnMap, sessionID)
	}
	s.udpAccess.Unlock()
}
