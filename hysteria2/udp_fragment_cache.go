package hysteria2

import (
	"sync"
	"time"

	"github.com/sagernet/sing-quic/hysteria2/internal/protocol"
	"github.com/sagernet/sing/common/buf"
)

const (
	udpFragmentTTL                     = 10 * time.Second
	maxUDPDefragBytesPerSession        = 256 << 10
	maxUDPDefragFragmentsPerSession    = 1024
	maxUDPDefragPacketsPerSession      = 64
	maxUDPDefragBytesPerConnection     = 2 << 20
	maxUDPDefragFragmentsPerConnection = 4096
	maxUDPDefragPacketsPerConnection   = 512
	maxUDPDefragDatagramSize           = protocol.MaxUDPSize
)

// udpFragmentBudget accounts every buffered fragment object and its payload
// bytes. The same type bounds one session's defragger and the aggregate of all
// sessions on one authenticated QUIC connection.
type udpFragmentBudget struct {
	access       sync.Mutex
	bytes        int
	fragments    int
	entries      int
	maxBytes     int
	maxFragments int
	maxEntries   int
}

func newUDPFragmentBudget(maxBytes, maxFragments, maxEntries int) *udpFragmentBudget {
	return &udpFragmentBudget{
		maxBytes:     maxBytes,
		maxFragments: maxFragments,
		maxEntries:   maxEntries,
	}
}

func newUDPConnectionFragmentBudget() *udpFragmentBudget {
	return newUDPFragmentBudget(maxUDPDefragBytesPerConnection, maxUDPDefragFragmentsPerConnection, maxUDPDefragPacketsPerConnection)
}

func (b *udpFragmentBudget) reserve(bytes, fragments, entries int) bool {
	if b == nil {
		return true
	}
	b.access.Lock()
	defer b.access.Unlock()
	if b.bytes+bytes > b.maxBytes || b.fragments+fragments > b.maxFragments || b.entries+entries > b.maxEntries {
		return false
	}
	b.bytes += bytes
	b.fragments += fragments
	b.entries += entries
	return true
}

func (b *udpFragmentBudget) release(bytes, fragments, entries int) {
	if b == nil {
		return
	}
	b.access.Lock()
	defer b.access.Unlock()
	b.bytes -= bytes
	b.fragments -= fragments
	b.entries -= entries
	if b.bytes < 0 || b.fragments < 0 || b.entries < 0 {
		// A negative value means ownership accounting was violated somewhere;
		// keep the counter usable for subsequent release paths while tests catch it.
		if b.bytes < 0 {
			b.bytes = 0
		}
		if b.fragments < 0 {
			b.fragments = 0
		}
		if b.entries < 0 {
			b.entries = 0
		}
	}
}

func (b *udpFragmentBudget) usage() (bytes, fragments, entries int) {
	if b == nil {
		return 0, 0, 0
	}
	b.access.Lock()
	defer b.access.Unlock()
	return b.bytes, b.fragments, b.entries
}

type udpDefragger struct {
	access           sync.Mutex
	packetMap        map[uint16]*packetItem
	sessionBudget    *udpFragmentBudget
	connectionBudget *udpFragmentBudget
	ttl              time.Duration
	timer            *time.Timer
	timerGeneration  uint64
	sequence         uint64
}

func newUDPDefragger() *udpDefragger {
	return &udpDefragger{
		packetMap:     make(map[uint16]*packetItem),
		sessionBudget: newUDPFragmentBudget(maxUDPDefragBytesPerSession, maxUDPDefragFragmentsPerSession, maxUDPDefragPacketsPerSession),
		ttl:           udpFragmentTTL,
	}
}

func (d *udpDefragger) setConnectionBudget(budget *udpFragmentBudget) {
	d.access.Lock()
	defer d.access.Unlock()
	d.connectionBudget = budget
}

type packetItem struct {
	messages []*udpMessage
	count    uint8
	bytes    int
	expires  time.Time
	sequence uint64
}

func (d *udpDefragger) entryCount() int {
	d.access.Lock()
	defer d.access.Unlock()
	return len(d.packetMap)
}

func (d *udpDefragger) reserveLocked(bytes, fragments, entries int) bool {
	if !d.sessionBudget.reserve(bytes, fragments, entries) {
		return false
	}
	if !d.connectionBudget.reserve(bytes, fragments, entries) {
		d.sessionBudget.release(bytes, fragments, entries)
		return false
	}
	return true
}

func (d *udpDefragger) releaseLocked(bytes, fragments, entries int) {
	d.sessionBudget.release(bytes, fragments, entries)
	d.connectionBudget.release(bytes, fragments, entries)
}

func (d *udpDefragger) removeItemLocked(key uint16, item *packetItem) {
	if d.packetMap[key] == item {
		delete(d.packetMap, key)
	}
	d.releaseLocked(item.bytes, int(item.count), 1)
	releaseMessages(item.messages)
}

func (d *udpDefragger) evictOldestLocked(exceptKey *uint16) bool {
	var oldestKey uint16
	var oldest *packetItem
	for key, item := range d.packetMap {
		if exceptKey != nil && key == *exceptKey {
			continue
		}
		if oldest == nil || item.expires.Before(oldest.expires) || (item.expires.Equal(oldest.expires) && item.sequence < oldest.sequence) {
			oldestKey = key
			oldest = item
		}
	}
	if oldest == nil {
		return false
	}
	d.removeItemLocked(oldestKey, oldest)
	return true
}

func (d *udpDefragger) reserveNewEntryLocked(bytes int) bool {
	for !d.reserveLocked(bytes, 1, 1) {
		if !d.evictOldestLocked(nil) {
			return false
		}
	}
	return true
}

func (d *udpDefragger) reserveExistingLocked(key uint16, bytes int) bool {
	for !d.reserveLocked(bytes, 1, 0) {
		if !d.evictOldestLocked(&key) {
			return false
		}
	}
	return true
}

func (d *udpDefragger) scheduleLocked() {
	d.timerGeneration++
	generation := d.timerGeneration
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
	var earliest time.Time
	for _, item := range d.packetMap {
		if earliest.IsZero() || item.expires.Before(earliest) {
			earliest = item.expires
		}
	}
	if earliest.IsZero() {
		return
	}
	d.timer = time.AfterFunc(time.Until(earliest), func() {
		d.expireTimer(generation)
	})
}

func (d *udpDefragger) expireTimer(generation uint64) {
	d.access.Lock()
	defer d.access.Unlock()
	if generation != d.timerGeneration {
		return
	}
	d.timer = nil
	d.expireLocked(time.Now())
	d.scheduleLocked()
}

func (d *udpDefragger) expireLocked(now time.Time) {
	for key, item := range d.packetMap {
		if !now.Before(item.expires) {
			d.removeItemLocked(key, item)
		}
	}
}

func (d *udpDefragger) feed(m *udpMessage) *udpMessage {
	d.access.Lock()
	defer d.access.Unlock()
	if m.fragmentTotal <= 1 {
		return m
	}
	if m.fragmentID >= m.fragmentTotal {
		m.releaseMessage()
		return nil
	}
	now := time.Now()
	d.expireLocked(now)
	if d.ttl <= 0 {
		d.ttl = udpFragmentTTL
	}
	messageBytes := m.data.Len()
	if messageBytes > maxUDPDefragDatagramSize {
		m.releaseMessage()
		return nil
	}
	key := m.packetID
	item := d.packetMap[key]
	if item != nil && int(m.fragmentTotal) != len(item.messages) {
		d.removeItemLocked(key, item)
		item = nil
	}
	if item == nil {
		if !d.reserveNewEntryLocked(messageBytes) {
			d.scheduleLocked()
			m.releaseMessage()
			return nil
		}
		item = &packetItem{
			messages: make([]*udpMessage, m.fragmentTotal),
			count:    1,
			bytes:    messageBytes,
			expires:  now.Add(d.ttl),
		}
		d.sequence++
		item.sequence = d.sequence
		item.messages[m.fragmentID] = m
		d.packetMap[key] = item
		d.scheduleLocked()
		return nil
	}
	if item.messages[m.fragmentID] != nil {
		m.releaseMessage()
		return nil
	}
	if !d.reserveExistingLocked(key, messageBytes) {
		d.scheduleLocked()
		m.releaseMessage()
		return nil
	}
	item.messages[m.fragmentID] = m
	item.bytes += messageBytes
	item.count++
	item.expires = now.Add(d.ttl)
	d.sequence++
	item.sequence = d.sequence
	if int(item.count) != len(item.messages) {
		d.scheduleLocked()
		return nil
	}
	if item.bytes > maxUDPDefragDatagramSize {
		d.removeItemLocked(key, item)
		d.scheduleLocked()
		return nil
	}
	newMessage := allocMessage()
	newMessage.sessionID = m.sessionID
	newMessage.packetID = m.packetID
	newMessage.destination = item.messages[0].destination
	if item.bytes > 0 {
		newMessage.data = buf.NewSize(item.bytes)
		for _, message := range item.messages {
			_, _ = newMessage.data.Write(message.data.Bytes())
			message.releaseMessage()
		}
	} else {
		newMessage.releaseMessage()
		for _, message := range item.messages {
			message.releaseMessage()
		}
		newMessage = nil
	}
	d.releaseLocked(item.bytes, int(item.count), 1)
	delete(d.packetMap, key)
	d.scheduleLocked()
	return newMessage
}

func (d *udpDefragger) clear() {
	d.access.Lock()
	defer d.access.Unlock()
	d.timerGeneration++
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
	for _, item := range d.packetMap {
		d.releaseLocked(item.bytes, int(item.count), 1)
		releaseMessages(item.messages)
	}
	d.packetMap = make(map[uint16]*packetItem)
}
