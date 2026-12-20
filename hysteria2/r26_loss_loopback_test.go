package hysteria2

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-quic/internal/testtls"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

func TestRound26Hysteria2LoopbackRecoversFromDroppedUDP(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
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

	proxy, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	upstream, err := net.DialUDP("udp4", nil, packetConn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	var clientAddress atomic.Pointer[net.UDPAddr]
	var clientDropped, serverDropped atomic.Int32
	go func() {
		buffer := make([]byte, 65535)
		var sequence int32
		for {
			n, address, readErr := proxy.ReadFromUDP(buffer)
			if readErr != nil {
				return
			}
			clientAddress.Store(address)
			sequence++
			if sequence == 3 {
				clientDropped.Add(1)
				continue
			}
			_, _ = upstream.Write(buffer[:n])
		}
	}()
	go func() {
		buffer := make([]byte, 65535)
		var sequence int32
		for {
			n, readErr := upstream.Read(buffer)
			if readErr != nil {
				return
			}
			sequence++
			if sequence == 2 {
				serverDropped.Add(1)
				continue
			}
			address := clientAddress.Load()
			if address != nil {
				_, _ = proxy.WriteToUDP(buffer[:n], address)
			}
		}
	}()

	client, err := NewClient(ClientOptions{
		Context:       ctx,
		Dialer:        r26Hysteria2Dialer{},
		Logger:        logger.NOP(),
		ServerAddress: M.SocksaddrFromNet(proxy.LocalAddr()),
		Password:      "password",
		TLSConfig:     clientTLS,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseWithError(net.ErrClosed)
	conn, err := client.DialConn(ctx, M.ParseSocksaddr("127.0.0.1:9"))
	if err != nil {
		t.Fatalf("dial through a UDP relay that drops the second server and third client datagrams: %v", err)
	}
	defer conn.Close()
	if _, err = conn.Write([]byte("question")); err != nil {
		t.Fatal(err)
	}
	if err = conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	response, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	if string(response) != "reply:question" {
		t.Fatalf("response through lossy relay = %q, want %q", response, "reply:question")
	}
	if err = <-handler.done; err != nil {
		t.Fatal(err)
	}
	if clientDropped.Load() == 0 || serverDropped.Load() == 0 {
		t.Fatalf("relay did not exercise both directions: clientDropped=%d serverDropped=%d",
			clientDropped.Load(), serverDropped.Load())
	}
	t.Logf("relay dropped c2s=%d s2c=%d UDP datagrams; QUIC recovered and the TCP exchange completed",
		clientDropped.Load(), serverDropped.Load())
}
