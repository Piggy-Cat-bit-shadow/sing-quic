package hysteria

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-quic/internal/testtls"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type r26HysteriaServerHalfCloseHandler struct {
	done chan error
}

func (h *r26HysteriaServerHalfCloseHandler) NewConnectionEx(_ context.Context, conn net.Conn, _ M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	go func() {
		defer conn.Close()
		question := make([]byte, len("question"))
		if _, err := io.ReadFull(conn, question); err != nil {
			h.done <- err
			return
		}
		if _, err := conn.Write([]byte("answer")); err != nil {
			h.done <- err
			return
		}
		closeWriter, ok := any(conn).(interface{ CloseWrite() error })
		if !ok {
			h.done <- errors.New("Hysteria server connection does not implement CloseWrite")
			return
		}
		if err := closeWriter.CloseWrite(); err != nil {
			h.done <- err
			return
		}
		rest, err := io.ReadAll(conn)
		if err == nil && string(rest) != "later" {
			err = errors.New("server received wrong late upload: " + string(rest))
		}
		h.done <- err
	}()
}

func (h *r26HysteriaServerHalfCloseHandler) NewPacketConnectionEx(context.Context, N.PacketConn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
}

func TestRound26HysteriaServerHalfCloseKeepsUploadOpen(t *testing.T) {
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
	handler := &r26HysteriaServerHalfCloseHandler{done: make(chan error, 1)}
	service, err := NewService[string](ServiceOptions{
		Context:    ctx,
		Logger:     logger.NOP(),
		SendBPS:    1_000_000,
		ReceiveBPS: 1_000_000,
		TLSConfig:  serverTLS,
		Handler:    handler,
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
		Dialer:        r26HysteriaDialer{},
		Logger:        logger.NOP(),
		ServerAddress: M.SocksaddrFromNet(packetConn.LocalAddr()),
		SendBPS:       1_000_000,
		ReceiveBPS:    1_000_000,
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
	if _, err = conn.Write([]byte("question")); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	answer, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	if string(answer) != "answer" {
		t.Fatalf("download side = %q, want answer", answer)
	}
	if _, err = conn.Write([]byte("later")); err != nil {
		t.Fatalf("upload write after peer FIN: %v", err)
	}
	closeWriter, ok := any(conn).(interface{ CloseWrite() error })
	if !ok {
		t.Fatal("Hysteria client connection does not implement CloseWrite")
	}
	if err = closeWriter.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if err = <-handler.done; err != nil {
		t.Fatal(err)
	}
}
