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
	s.udpAccess.RLock()
	udpConn, loaded := s.udpConnMap[sessionID]
	s.udpAccess.RUnlock()
	if !loaded || common.Done(udpConn.ctx) {
		user, _ := s.authenticatedUser()
		var newConn *udpPacketConn
		newConn = newUDPPacketConn(auth.ContextWithUser(s.ctx, user), s.quicConn, func() {
			s.removeUDPSession(sessionID, newConn)
		})
		newConn.sessionID = sessionID
		s.udpAccess.Lock()
		s.udpConnMap[sessionID] = newConn
		s.udpAccess.Unlock()
		newCtx, wrappedConn := canceler.NewPacketConn(newConn.ctx, newConn, s.udpTimeout)
		go s.handler.NewPacketConnectionEx(newCtx, wrappedConn, M.SocksaddrFromNet(s.quicConn.RemoteAddr()).Unwrap(), M.ParseSocksaddr(message.destination).Unwrap(), nil)
		udpConn = newConn
	}
	udpConn.inputPacket(message)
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
