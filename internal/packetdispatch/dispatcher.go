// Package packetdispatch serializes client UDP datagram handling per session
// while allowing different sessions to make progress independently.
package packetdispatch

import "sync"

// DefaultQueueLimit matches the per-flow decoded datagram queue capacity.
const DefaultQueueLimit = 64

// Dispatcher preserves arrival order for messages with the same key and runs
// different keys concurrently. Pending messages are bounded per key; excess
// messages are dropped, matching the existing lossy per-flow datagram queue.
type Dispatcher struct {
	handle func(data []byte) error
	fail   func(error)
	limit  int

	mu     sync.Mutex
	queues map[uint64]*queue
	closed bool
	wg     sync.WaitGroup
}

type queue struct {
	pending [][]byte
	running bool
}

func New(limit int, handle func(data []byte) error, fail func(error)) *Dispatcher {
	if limit <= 0 {
		limit = 1
	}
	return &Dispatcher{
		handle: handle,
		fail:   fail,
		limit:  limit,
		queues: make(map[uint64]*queue),
	}
}

// Enqueue appends data to the key's ordered queue. It returns false when the
// dispatcher is closed or the key's bounded queue is full.
func (d *Dispatcher) Enqueue(key uint64, data []byte) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return false
	}
	q := d.queues[key]
	if q == nil {
		q = new(queue)
		d.queues[key] = q
	}
	if len(q.pending) >= d.limit {
		return false
	}
	q.pending = append(q.pending, data)
	if !q.running {
		q.running = true
		d.wg.Add(1)
		go d.worker(key, q)
	}
	return true
}

func (d *Dispatcher) worker(key uint64, q *queue) {
	defer d.wg.Done()
	for {
		d.mu.Lock()
		if d.closed || len(q.pending) == 0 {
			if !d.closed && len(q.pending) == 0 {
				delete(d.queues, key)
			}
			d.mu.Unlock()
			return
		}
		data := q.pending[0]
		q.pending[0] = nil
		q.pending = q.pending[1:]
		d.mu.Unlock()
		if err := d.handle(data); err != nil {
			d.Close()
			d.fail(err)
			return
		}
	}
}

// Close stops dispatching queued messages. In-flight handle calls finish
// normally; their workers return as soon as the callback returns.
func (d *Dispatcher) Close() {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	d.closed = true
	for _, q := range d.queues {
		clear(q.pending)
	}
	d.queues = nil
	d.mu.Unlock()
}

// Wait blocks until all worker goroutines have returned. Close must be called
// first and no further Enqueue may race with Wait.
func (d *Dispatcher) Wait() {
	d.wg.Wait()
}
