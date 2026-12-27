package packetdispatch

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestDispatcherOrderPerKeyAndIndependentKeys(t *testing.T) {
	slowEntered := make(chan struct{}, 1)
	releaseSlow := make(chan struct{})
	fastDone := make(chan struct{}, 1)
	key1Done := make(chan struct{}, 1)
	var mu sync.Mutex
	got := make(map[uint64][]byte)
	dispatcher := New(DefaultQueueLimit, func(data []byte) error {
		if data[0] == 1 && data[1] == 0 {
			slowEntered <- struct{}{}
			<-releaseSlow
		}
		mu.Lock()
		got[uint64(data[0])] = append(got[uint64(data[0])], data[1])
		mu.Unlock()
		if data[0] == 2 {
			fastDone <- struct{}{}
		}
		if data[0] == 1 && data[1] == 2 {
			key1Done <- struct{}{}
		}
		return nil
	}, func(err error) { t.Errorf("unexpected failure: %v", err) })
	if !dispatcher.Enqueue(1, []byte{1, 0}) {
		t.Fatal("first enqueue was rejected")
	}
	select {
	case <-slowEntered:
	case <-time.After(time.Second):
		t.Fatal("slow handler did not start")
	}
	if !dispatcher.Enqueue(1, []byte{1, 1}) || !dispatcher.Enqueue(1, []byte{1, 2}) {
		t.Fatal("ordered enqueues were rejected")
	}
	if !dispatcher.Enqueue(2, []byte{2, 0}) {
		t.Fatal("independent enqueue was rejected")
	}
	select {
	case <-fastDone:
	case <-time.After(250 * time.Millisecond):
		t.Fatal("another key was blocked by the slow key")
	}
	close(releaseSlow)
	select {
	case <-key1Done:
	case <-time.After(time.Second):
		t.Fatal("slow key did not drain in order")
	}
	dispatcher.Close()
	dispatcher.Wait()
	mu.Lock()
	defer mu.Unlock()
	if string(got[1]) != string([]byte{0, 1, 2}) {
		t.Fatalf("key 1 order = %v, want [0 1 2]", got[1])
	}
	if string(got[2]) != string([]byte{0}) {
		t.Fatalf("key 2 order = %v, want [0]", got[2])
	}
}

func TestDispatcherBoundsPendingQueue(t *testing.T) {
	const limit = 4
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	var handled atomic.Int32
	dispatcher := New(limit, func(data []byte) error {
		handled.Add(1)
		if data[1] == 0 {
			entered <- struct{}{}
			<-release
		}
		return nil
	}, func(err error) { t.Errorf("unexpected failure: %v", err) })
	if !dispatcher.Enqueue(1, []byte{1, 0}) {
		t.Fatal("first enqueue was rejected")
	}
	<-entered
	accepted := 1
	for index := 1; index <= 100; index++ {
		if dispatcher.Enqueue(1, []byte{1, byte(index)}) {
			accepted++
		}
	}
	if accepted != limit+1 {
		t.Fatalf("accepted %d pending messages, want %d", accepted, limit+1)
	}
	close(release)
	deadline := time.Now().Add(time.Second)
	for handled.Load() != int32(limit+1) {
		if time.Now().After(deadline) {
			t.Fatalf("handled %d messages, want %d", handled.Load(), limit+1)
		}
		time.Sleep(time.Millisecond)
	}
	dispatcher.Close()
	dispatcher.Wait()
	if handled.Load() != limit+1 {
		t.Fatalf("handled %d messages after drain, want %d", handled.Load(), limit+1)
	}
}

func TestDispatcherCloseDropsQueuedMessages(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	var handled atomic.Int32
	dispatcher := New(DefaultQueueLimit, func(data []byte) error {
		handled.Add(1)
		if data[1] == 0 {
			entered <- struct{}{}
			<-release
		}
		return nil
	}, func(err error) { t.Errorf("unexpected failure: %v", err) })
	if !dispatcher.Enqueue(1, []byte{1, 0}) {
		t.Fatal("first enqueue was rejected")
	}
	<-entered
	for index := 1; index <= 8; index++ {
		if !dispatcher.Enqueue(1, []byte{1, byte(index)}) {
			t.Fatal("queue rejected before limit")
		}
	}
	dispatcher.Close()
	close(release)
	dispatcher.Wait()
	if handled.Load() != 1 {
		t.Fatalf("handled %d messages after close, want 1", handled.Load())
	}
}
