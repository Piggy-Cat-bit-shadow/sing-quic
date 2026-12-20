package tuic

import "time"

const (
	maxPendingTUICBytesPerSession        = 256 << 10
	maxPendingTUICBytesPerConnection     = 1 << 20
	maxPendingTUICFragmentsPerConnection = 2048
)

func (s *serverSession[U]) expirePendingLocked(now time.Time) {
	for sessionID, expires := range s.pendingExpires {
		if now.Before(expires) {
			continue
		}
		group := s.pendingMessages[sessionID]
		delete(s.pendingMessages, sessionID)
		delete(s.pendingExpires, sessionID)
		var bytes int
		for _, message := range group {
			bytes += message.data.Len()
		}
		s.pendingBudget.release(bytes, len(group), 0)
		s.pendingBytes -= bytes
		s.pendingFragments -= len(group)
		releaseMessages(group)
	}
}

func (s *serverSession[U]) schedulePendingLocked() {
	s.pendingTimerGen++
	generation := s.pendingTimerGen
	if s.pendingTimer != nil {
		s.pendingTimer.Stop()
		s.pendingTimer = nil
	}
	var earliest time.Time
	for _, expires := range s.pendingExpires {
		if earliest.IsZero() || expires.Before(earliest) {
			earliest = expires
		}
	}
	if earliest.IsZero() {
		return
	}
	s.pendingTimer = time.AfterFunc(time.Until(earliest), func() {
		s.expirePendingTimer(generation)
	})
}

func (s *serverSession[U]) expirePendingTimer(generation uint64) {
	s.pendingAccess.Lock()
	defer s.pendingAccess.Unlock()
	if generation != s.pendingTimerGen {
		return
	}
	s.pendingTimer = nil
	s.expirePendingLocked(time.Now())
	s.schedulePendingLocked()
}

func (s *serverSession[U]) addPendingLocked(sessionID uint16, message *udpMessage) bool {
	now := time.Now()
	s.expirePendingLocked(now)
	if s.pendingTTL <= 0 {
		s.pendingTTL = udpFragmentTTL
	}
	group := s.pendingMessages[sessionID]
	if len(group) >= maxPendingTUICFragmentsPerSession {
		return false
	}
	var groupBytes int
	for _, pendingMessage := range group {
		groupBytes += pendingMessage.data.Len()
	}
	messageBytes := message.data.Len()
	if groupBytes+messageBytes > maxPendingTUICBytesPerSession {
		return false
	}
	if !s.pendingBudget.reserve(messageBytes, 1, 0) {
		return false
	}
	s.pendingMessages[sessionID] = append(group, message)
	s.pendingExpires[sessionID] = now.Add(s.pendingTTL)
	s.pendingBytes += messageBytes
	s.pendingFragments++
	s.schedulePendingLocked()
	return true
}

func (s *serverSession[U]) takePendingLocked(sessionID uint16) []*udpMessage {
	group := s.pendingMessages[sessionID]
	if len(group) == 0 {
		return nil
	}
	delete(s.pendingMessages, sessionID)
	delete(s.pendingExpires, sessionID)
	var bytes int
	for _, message := range group {
		bytes += message.data.Len()
	}
	s.pendingBudget.release(bytes, len(group), 0)
	s.pendingBytes -= bytes
	s.pendingFragments -= len(group)
	s.schedulePendingLocked()
	return group
}

func (s *serverSession[U]) clearPendingLocked() {
	s.pendingTimerGen++
	if s.pendingTimer != nil {
		s.pendingTimer.Stop()
		s.pendingTimer = nil
	}
	for _, group := range s.pendingMessages {
		releaseMessages(group)
	}
	if s.pendingBudget != nil {
		s.pendingBudget.release(s.pendingBytes, s.pendingFragments, 0)
	}
	s.pendingMessages = make(map[uint16][]*udpMessage)
	s.pendingExpires = make(map[uint16]time.Time)
	s.pendingBytes = 0
	s.pendingFragments = 0
}
