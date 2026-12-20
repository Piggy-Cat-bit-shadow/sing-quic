package tuic

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-quic/internal/testtls"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type r26HalfCloseHandler struct {
	done chan error
}

func (h *r26HalfCloseHandler) NewConnectionEx(_ context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	go func() {
		defer conn.Close()
		payload, err := io.ReadAll(conn)
		if err == nil {
			_, err = conn.Write(append([]byte("reply:"), payload...))
		}
		h.done <- err
	}()
}

func (h *r26HalfCloseHandler) NewPacketConnectionEx(context.Context, N.PacketConn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
}

func TestRound26TUICClientHalfCloseDeliversResponse(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	serverTLS, clientTLS, err := testtls.NewLoopbackTLSPair()
	if err != nil {
		t.Fatal(err)
	}
	serverTLS.SetNextProtos([]string{"tuic"})
	clientTLS.SetNextProtos([]string{"tuic"})
	packetConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer packetConn.Close()
	handler := &r26HalfCloseHandler{done: make(chan error, 1)}
	service, err := NewService[string](ServiceOptions{
		Context:     ctx,
		Logger:      logger.NOP(),
		TLSConfig:   serverTLS,
		Handler:     handler,
		Heartbeat:   time.Hour,
		AuthTimeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	userID := [16]byte{5, 6, 7, 8}
	service.UpdateUsers([]string{"u"}, [][16]byte{userID}, []string{"password"})
	if err := service.Start(packetConn); err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	client, err := NewClient(ClientOptions{
		Context:       ctx,
		Dialer:        r26Dialer{},
		ServerAddress: M.SocksaddrFromNet(packetConn.LocalAddr()),
		TLSConfig:     clientTLS,
		UUID:          userID,
		Password:      "password",
		Heartbeat:     time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseWithError(net.ErrClosed)
	conn, err := client.DialConn(ctx, M.ParseSocksaddr("127.0.0.1:9"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err = conn.Write([]byte("question")); err != nil {
		t.Fatal(err)
	}
	closeWriter, ok := any(conn).(interface{ CloseWrite() error })
	if !ok {
		t.Fatal("TUIC clientConn does not implement CloseWrite: upload EOF closes the response side")
	}
	if err = closeWriter.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	response, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	if string(response) != "reply:question" {
		t.Fatalf("response after half-close = %q, want %q", response, "reply:question")
	}
	if err = <-handler.done; err != nil {
		t.Fatalf("server handler: %v", err)
	}
}

func TestRound26TUICCloseWriteBeforePayloadSendsConnect(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	serverTLS, clientTLS, err := testtls.NewLoopbackTLSPair()
	if err != nil {
		t.Fatal(err)
	}
	packetConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer packetConn.Close()
	handler := &r26HalfCloseHandler{done: make(chan error, 1)}
	service, err := NewService[string](ServiceOptions{
		Context:     ctx,
		Logger:      logger.NOP(),
		TLSConfig:   serverTLS,
		Handler:     handler,
		Heartbeat:   time.Hour,
		AuthTimeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	userID := [16]byte{9, 10, 11, 12}
	service.UpdateUsers([]string{"u"}, [][16]byte{userID}, []string{"password"})
	if err := service.Start(packetConn); err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	client, err := NewClient(ClientOptions{
		Context:       ctx,
		Dialer:        r26Dialer{},
		ServerAddress: M.SocksaddrFromNet(packetConn.LocalAddr()),
		TLSConfig:     clientTLS,
		UUID:          userID,
		Password:      "password",
		Heartbeat:     time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseWithError(net.ErrClosed)
	conn, err := client.DialConn(ctx, M.ParseSocksaddr("127.0.0.1:9"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	closeWriter, ok := any(conn).(interface{ CloseWrite() error })
	if !ok {
		t.Fatal("TUIC clientConn does not implement CloseWrite")
	}
	if err = closeWriter.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	response, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	if string(response) != "reply:" {
		t.Fatalf("zero-payload response = %q, want %q", response, "reply:")
	}
	if err = <-handler.done; err != nil {
		t.Fatalf("server handler: %v", err)
	}
}
