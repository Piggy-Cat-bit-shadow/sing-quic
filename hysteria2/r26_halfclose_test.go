package hysteria2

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

type r26Hysteria2Dialer struct{}

func (r26Hysteria2Dialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, destination.String())
}

func (r26Hysteria2Dialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return (&net.ListenConfig{}).ListenPacket(ctx, "udp", "")
}

type r26Hysteria2HalfCloseHandler struct {
	done chan error
}

func (h *r26Hysteria2HalfCloseHandler) NewConnectionEx(_ context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	go func() {
		defer conn.Close()
		payload, err := io.ReadAll(conn)
		if err == nil {
			_, err = conn.Write(append([]byte("reply:"), payload...))
		}
		h.done <- err
	}()
}

func (h *r26Hysteria2HalfCloseHandler) NewPacketConnectionEx(context.Context, N.PacketConn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
}

func runR26Hysteria2HalfClose(t *testing.T, expected string, writeFirst bool) {
	t.Helper()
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
	handler := &r26Hysteria2HalfCloseHandler{done: make(chan error, 1)}
	service, err := NewService[string](ServiceOptions{
		Context:    ctx,
		Logger:     logger.NOP(),
		TLSConfig:  serverTLS,
		Handler:    handler,
		UDPTimeout: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	service.UpdateUsers([]string{"u"}, []string{"password"})
	if err := service.Start(packetConn); err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	client, err := NewClient(ClientOptions{
		Context:       ctx,
		Dialer:        r26Hysteria2Dialer{},
		Logger:        logger.NOP(),
		ServerAddress: M.SocksaddrFromNet(packetConn.LocalAddr()),
		Password:      "password",
		TLSConfig:     clientTLS,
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
	if writeFirst {
		if _, err = conn.Write([]byte("question")); err != nil {
			t.Fatal(err)
		}
	}
	closeWriter, ok := any(conn).(interface{ CloseWrite() error })
	if !ok {
		t.Fatal("Hysteria2 clientConn does not implement CloseWrite")
	}
	if err = closeWriter.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	response, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	if string(response) != expected {
		t.Fatalf("response after half-close = %q, want %q", response, expected)
	}
	if err = <-handler.done; err != nil {
		t.Fatalf("server handler: %v", err)
	}
}

func TestRound26Hysteria2ClientHalfCloseDeliversResponse(t *testing.T) {
	runR26Hysteria2HalfClose(t, "reply:question", true)
}

func TestRound26Hysteria2CloseWriteBeforePayloadSendsRequest(t *testing.T) {
	runR26Hysteria2HalfClose(t, "reply:", false)
}
