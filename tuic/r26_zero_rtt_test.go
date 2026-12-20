package tuic

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-quic/internal/testtls"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type r26EchoHandler struct{}

func (r26EchoHandler) NewConnectionEx(_ context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	go func() {
		_, _ = io.Copy(conn, conn)
		_ = conn.Close()
	}()
}

func (r26EchoHandler) NewPacketConnectionEx(context.Context, N.PacketConn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
}

type r26Dialer struct{}

func (r26Dialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, destination.String())
}

func (r26Dialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return (&net.ListenConfig{}).ListenPacket(ctx, "udp", "")
}

type r26RecordingCache struct {
	access  sync.Mutex
	inner   tls.ClientSessionCache
	tickets chan struct{}
}

func newR26RecordingCache() *r26RecordingCache {
	return &r26RecordingCache{inner: tls.NewLRUClientSessionCache(8), tickets: make(chan struct{}, 8)}
}

func (c *r26RecordingCache) Get(sessionKey string) (*tls.ClientSessionState, bool) {
	c.access.Lock()
	defer c.access.Unlock()
	return c.inner.Get(sessionKey)
}

func (c *r26RecordingCache) Put(sessionKey string, session *tls.ClientSessionState) {
	c.access.Lock()
	c.inner.Put(sessionKey, session)
	c.access.Unlock()
	if session != nil {
		select {
		case c.tickets <- struct{}{}:
		default:
		}
	}
}

func TestRound26TUICZeroRTTRetainsExporterAfterResumption(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	serverTLS, clientTLS, err := testtls.NewLoopbackTLSPair()
	if err != nil {
		t.Fatal(err)
	}
	serverTLS.SetNextProtos([]string{"tuic"})
	clientTLS.SetNextProtos([]string{"tuic"})
	cache := newR26RecordingCache()
	clientTLS.Standard().ClientSessionCache = cache
	packetConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer packetConn.Close()
	userID := [16]byte{1, 2, 3, 4}
	service, err := NewService[string](ServiceOptions{
		Context:          ctx,
		Logger:           logger.NOP(),
		TLSConfig:        serverTLS,
		Handler:          r26EchoHandler{},
		ZeroRTTHandshake: true,
		Heartbeat:        time.Hour,
		AuthTimeout:      3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	service.UpdateUsers([]string{"u"}, [][16]byte{userID}, []string{"password"})
	if err := service.Start(packetConn); err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	newClient := func() *Client {
		client, err := NewClient(ClientOptions{
			Context:          ctx,
			Dialer:           r26Dialer{},
			ServerAddress:    M.SocksaddrFromNet(packetConn.LocalAddr()),
			TLSConfig:        clientTLS,
			UUID:             userID,
			Password:         "password",
			Heartbeat:        time.Hour,
			ZeroRTTHandshake: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		return client
	}

	firstClient := newClient()
	firstConn, err := firstClient.DialConn(ctx, M.ParseSocksaddr("127.0.0.1:9"))
	if err != nil {
		t.Fatalf("first DialConn: %v", err)
	}
	// Writing the TCPRequest drives the stream to the server handler. Reading
	// its echo also leaves time for the post-handshake NewSessionTicket.
	if _, err = firstConn.Write([]byte("first")); err != nil {
		t.Fatalf("first write: %v", err)
	}
	echo := make([]byte, 5)
	if _, err = io.ReadFull(firstConn, echo); err != nil {
		t.Fatalf("first echo: %v", err)
	}
	select {
	case <-cache.tickets:
	case <-ctx.Done():
		t.Fatal("first connection did not cache a session ticket")
	}
	_ = firstConn.Close()
	_ = firstClient.CloseWithError(net.ErrClosed)

	secondClient := newClient()
	defer secondClient.CloseWithError(net.ErrClosed)
	secondConn, err := secondClient.DialConn(ctx, M.ParseSocksaddr("127.0.0.1:9"))
	if err != nil {
		t.Fatalf("resumed 0-RTT DialConn failed: %v", err)
	}
	if !secondClient.conn.quicConn.ConnectionState().Used0RTT {
		t.Fatal("the resumed connection did not exercise 0-RTT; the exporter race was not tested")
	}
	defer secondConn.Close()
	if _, err = secondConn.Write([]byte("hello")); err != nil {
		t.Fatalf("resumed write: %v", err)
	}
	echo = make([]byte, 5)
	if _, err = io.ReadFull(secondConn, echo); err != nil {
		t.Fatalf("resumed echo: %v", err)
	}
	if string(echo) != "hello" {
		t.Fatalf("resumed echo = %q, want hello", echo)
	}
}
