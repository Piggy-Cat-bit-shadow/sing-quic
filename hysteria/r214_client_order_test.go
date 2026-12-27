package hysteria

import (
	"bytes"
	"context"
	"encoding/binary"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-quic/internal/testtls"
)

const r214Delay = 300 * time.Millisecond

type r214NopCloser struct{}

func (r214NopCloser) Close() error { return nil }

type r214Harness struct {
	ctx         context.Context
	cancel      context.CancelFunc
	clientConn  *quic.Conn
	serverConn  *quic.Conn
	listener    *quic.Listener
	conn        *clientQUICConnection
	client      *Client
	packetConns map[uint32]*udpPacketConn
}

func newR214Harness(t *testing.T, sessionIDs ...uint32) *r214Harness {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	serverTLS, clientTLS, err := testtls.NewLoopbackTLSPair()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	listener, err := quic.ListenAddr("127.0.0.1:0", serverTLS.Standard(), &quic.Config{EnableDatagrams: true})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	acceptCh := make(chan *quic.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		serverConn, err := listener.Accept(ctx)
		if err != nil {
			acceptErr <- err
			return
		}
		acceptCh <- serverConn
	}()
	clientConn, err := quic.DialAddr(ctx, listener.Addr().String(), clientTLS.Standard(), &quic.Config{EnableDatagrams: true})
	if err != nil {
		_ = listener.Close()
		cancel()
		t.Fatal(err)
	}
	var serverConn *quic.Conn
	select {
	case serverConn = <-acceptCh:
	case err = <-acceptErr:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	packetConns := make(map[uint32]*udpPacketConn, len(sessionIDs))
	for _, sessionID := range sessionIDs {
		packetConn := newUDPPacketConn(ctx, clientConn, func() {})
		packetConn.sessionID = sessionID
		packetConns[sessionID] = packetConn
	}
	conn := &clientQUICConnection{
		quicConn:       clientConn,
		rawConn:        r214NopCloser{},
		connDone:       make(chan struct{}),
		udpConnMap:     packetConns,
		closeIdle:      new(atomic.Bool),
		fragmentBudget: newUDPConnectionFragmentBudget(),
	}
	t.Cleanup(func() {
		_ = clientConn.CloseWithError(0, "")
		_ = serverConn.CloseWithError(0, "")
		_ = listener.Close()
		cancel()
	})
	return &r214Harness{
		ctx:         ctx,
		cancel:      cancel,
		clientConn:  clientConn,
		serverConn:  serverConn,
		listener:    listener,
		conn:        conn,
		client:      &Client{ctx: ctx},
		packetConns: packetConns,
	}
}

func (h *r214Harness) start() <-chan struct{} {
	done := make(chan struct{})
	go func() {
		h.client.loopMessages(h.conn)
		close(done)
	}()
	return done
}

func (h *r214Harness) stop(done <-chan struct{}) {
	_ = h.clientConn.CloseWithError(0, "")
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		panic("r214: loopMessages did not return after connection close")
	}
	beforeHandleMessage = nil
}

func r214HysteriaDatagram(sessionID uint32, packetID uint16, payload string) []byte {
	var message bytes.Buffer
	_ = binary.Write(&message, binary.BigEndian, sessionID)
	_ = binary.Write(&message, binary.BigEndian, uint16(7))
	message.WriteString("1.2.3.4")
	_ = binary.Write(&message, binary.BigEndian, uint16(53))
	_ = binary.Write(&message, binary.BigEndian, packetID)
	message.WriteByte(0) // fragmentID
	message.WriteByte(1) // fragmentTotal
	_ = binary.Write(&message, binary.BigEndian, uint16(len(payload)))
	message.WriteString(payload)
	return message.Bytes()
}

func r214Send(t *testing.T, serverConn *quic.Conn, sessionID uint32, packetID uint16, payload string) {
	t.Helper()
	if err := serverConn.SendDatagram(r214HysteriaDatagram(sessionID, packetID, payload)); err != nil {
		t.Fatal(err)
	}
}

func r214Read(t *testing.T, packetConn *udpPacketConn, timeout time.Duration) string {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case message := <-packetConn.data:
		payload := string(append([]byte(nil), message.data.Bytes()...))
		message.releaseMessage()
		return payload
	case <-timer.C:
		t.Fatal("r214: timed out waiting for datagram")
		return ""
	}
}

func TestR214ClientDatagramOrderWithinSession(t *testing.T) {
	h := newR214Harness(t, 1)
	packetConn := h.packetConns[1]
	entered := make(chan struct{}, 1)
	beforeHandleMessage = func(data []byte) {
		if bytes.HasSuffix(data, []byte("A")) {
			select {
			case entered <- struct{}{}:
			default:
			}
			time.Sleep(r214Delay)
		}
	}
	done := h.start()
	defer h.stop(done)
	r214Send(t, h.serverConn, 1, 1, "A")
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("r214: A handler did not enter")
	}
	r214Send(t, h.serverConn, 1, 2, "B")
	first := r214Read(t, packetConn, 2*time.Second)
	second := r214Read(t, packetConn, 2*time.Second)
	if first != "A" || second != "B" {
		t.Fatalf("r214: per-session delivery order = %q,%q, want A,B", first, second)
	}
}

func TestR214SlowSessionDoesNotBlockAnotherSession(t *testing.T) {
	h := newR214Harness(t, 1, 2)
	entered := make(chan struct{}, 1)
	beforeHandleMessage = func(data []byte) {
		if bytes.HasSuffix(data, []byte("A")) {
			entered <- struct{}{}
			time.Sleep(r214Delay)
		}
	}
	done := h.start()
	defer h.stop(done)
	r214Send(t, h.serverConn, 1, 1, "A")
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("r214: slow handler did not enter")
	}
	r214Send(t, h.serverConn, 2, 1, "C")
	if got := r214Read(t, h.packetConns[2], 250*time.Millisecond); got != "C" {
		t.Fatalf("r214: other session delivery = %q, want C", got)
	}
	if got := r214Read(t, h.packetConns[1], 2*time.Second); got != "A" {
		t.Fatalf("r214: slow session delivery = %q, want A", got)
	}
}

func TestR214CloseDropsQueuedMessagesAndStopsWorker(t *testing.T) {
	h := newR214Harness(t, 1)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseWorker := func() {
		releaseOnce.Do(func() { close(release) })
	}
	entered := make(chan struct{}, 1)
	var calls atomic.Int32
	beforeHandleMessage = func(data []byte) {
		calls.Add(1)
		if bytes.HasSuffix(data, []byte("A")) {
			select {
			case entered <- struct{}{}:
			default:
			}
			<-release
		}
	}
	done := h.start()
	defer func() {
		releaseWorker()
		_ = h.clientConn.CloseWithError(0, "")
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("r214: loopMessages did not return after close")
		}
		beforeHandleMessage = nil
	}()
	r214Send(t, h.serverConn, 1, 1, "A")
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("r214: blocked handler did not enter")
	}
	for index := 0; index < 8; index++ {
		r214Send(t, h.serverConn, 1, uint16(2+index), "A")
	}
	time.Sleep(50 * time.Millisecond)
	_ = h.clientConn.CloseWithError(0, "")
	select {
	case <-h.conn.connDone:
	case <-time.After(time.Second):
		t.Fatal("r214: connection close was not observed")
	}
	releaseWorker()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("r214: loopMessages did not return after close")
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("r214: handled %d messages after close, want only the blocked first message", got)
	}
}
