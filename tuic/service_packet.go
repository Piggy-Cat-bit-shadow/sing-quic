package tuic

import (
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/canceler"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

const maxPendingTUICFragmentsPerSession = 255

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
	// Address=None is defined only for non-first fragments. A QUIC datagram
	// can deliver such a fragment before fragment 0, whose address is the
	// target. Buffer the orphan until a destination-bearing fragment creates
	// the relay session; starting the handler now would route a valid target as
	// the invalid address :0 (and would make that empty address the session's
	// policy decision).
	if message.fragmentTotal > 1 && !message.destination.IsValid() {
		s.pendingAccess.Lock()
		select {
		case <-s.connDone:
			s.pendingAccess.Unlock()
			message.releaseMessage()
			return
		default:
		}
		s.udpAccess.RLock()
		existing := s.udpConnMap[sessionID]
		s.udpAccess.RUnlock()
		if existing == nil || common.Done(existing.ctx) {
			if s.pendingMessages == nil {
				s.pendingMessages = make(map[uint16][]*udpMessage)
			}
			pending := s.pendingMessages[sessionID]
			if len(pending) >= maxPendingTUICFragmentsPerSession {
				s.pendingAccess.Unlock()
				message.releaseMessage()
				return
			}
			s.pendingMessages[sessionID] = append(pending, message)
			s.pendingAccess.Unlock()
			return
		}
		s.pendingAccess.Unlock()
		existing.inputPacket(message)
		return
	}
	s.pendingAccess.Lock()
	var pending []*udpMessage
	if s.pendingMessages != nil {
		pending = s.pendingMessages[sessionID]
		delete(s.pendingMessages, sessionID)
	}
	udpConn, created := s.getOrCreateUDPSession(sessionID, func() *udpPacketConn {
		var newConn *udpPacketConn
		newConn = newUDPPacketConn(auth.ContextWithUser(s.ctx, s.authUser), s.quicConn, udpStream, true, func() {
			s.removeUDPSession(sessionID, newConn)
		})
		newConn.sessionID = sessionID
		return newConn
	})
	if udpConn == nil {
		s.pendingAccess.Unlock()
		releaseMessages(pending)
		message.releaseMessage()
		return
	}
	if created {
		newCtx, wrappedConn := canceler.NewPacketConn(udpConn.ctx, udpConn, s.udpTimeout)
		go s.handler.NewPacketConnectionEx(newCtx, wrappedConn, M.SocksaddrFromNet(s.quicConn.RemoteAddr()).Unwrap(), message.destination, nil)
	}
	for _, pendingMessage := range pending {
		udpConn.inputPacket(pendingMessage)
	}
	udpConn.inputPacket(message)
	s.pendingAccess.Unlock()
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
