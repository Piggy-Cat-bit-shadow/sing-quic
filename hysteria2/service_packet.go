package hysteria2

import (
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/canceler"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

func (s *serverSession[U]) loopMessages() {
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
	message := allocMessage()
	err := decodeUDPMessage(message, data)
	if err != nil {
		message.releaseMessage()
		return E.Cause(err, "decode UDP message")
	}
	s.handleUDPMessage(message)
	return nil
}

func (s *serverSession[U]) handleUDPMessage(message *udpMessage) {
	sessionID := message.sessionID
	user, _ := s.authenticatedUser()
	udpConn, created := s.getOrCreateUDPSession(sessionID, func() *udpPacketConn {
		var newConn *udpPacketConn
		newConn = newUDPPacketConn(auth.ContextWithUser(s.ctx, user), s.quicConn, func() {
			s.removeUDPSession(sessionID, newConn)
		})
		newConn.defragger.setConnectionBudget(s.fragmentBudget)
		newConn.sessionID = sessionID
		return newConn
	})
	if udpConn == nil {
		message.releaseMessage()
		return
	}
	if created {
		newCtx, wrappedConn := canceler.NewPacketConn(udpConn.ctx, udpConn, s.udpTimeout)
		go s.handler.NewPacketConnectionEx(newCtx, wrappedConn, M.SocksaddrFromNet(s.quicConn.RemoteAddr()).Unwrap(), M.ParseSocksaddr(message.destination).Unwrap(), nil)
	}
	udpConn.inputPacket(message)
}

func (s *serverSession[U]) getOrCreateUDPSession(sessionID uint32, create func() *udpPacketConn) (*udpPacketConn, bool) {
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

// removeUDPSession removes only the exact packet connection that registered
// this cleanup. A closed session's asynchronous Close/onDestroy can run after
// the same ID has already been reused for a replacement session; deleting by
// ID alone would evict the live replacement.
func (s *serverSession[U]) removeUDPSession(sessionID uint32, expected *udpPacketConn) {
	s.udpAccess.Lock()
	if s.udpConnMap[sessionID] == expected {
		delete(s.udpConnMap, sessionID)
	}
	s.udpAccess.Unlock()
}
