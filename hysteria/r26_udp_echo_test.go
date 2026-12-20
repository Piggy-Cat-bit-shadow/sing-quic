package hysteria

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-quic/internal/testtls"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type r26HysteriaUDPEchoHandler struct{}

func (r26HysteriaUDPEchoHandler) NewConnectionEx(context.Context, net.Conn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
}

func (r26HysteriaUDPEchoHandler) NewPacketConnectionEx(_ context.Context, conn N.PacketConn, _ M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	go func() {
		defer conn.Close()
		for {
			packet := buf.NewPacket()
			destination, err := conn.ReadPacket(packet)
			if err != nil {
				packet.Release()
				return
			}
			if err = conn.WritePacket(packet, destination); err != nil {
				return
			}
		}
	}()
}

func TestRound26HysteriaUDPEchoFragmentedDatagram(t *testing.T) {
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
	service, err := NewService[string](ServiceOptions{
		Context:    ctx,
		Logger:     logger.NOP(),
		SendBPS:    1_000_000,
		ReceiveBPS: 1_000_000,
		TLSConfig:  serverTLS,
		Handler:    r26HysteriaUDPEchoHandler{},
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
	target := M.ParseSocksaddr("127.0.0.1:5353")
	session, err := client.ListenPacket(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	payload := bytes.Repeat([]byte{0x55, 0x17, 0x91}, 1150)
	if _, err = session.WriteTo(payload, target.UDPAddr()); err != nil {
		t.Fatal(err)
	}
	_ = session.SetReadDeadline(time.Now().Add(5 * time.Second))
	response := make([]byte, 4096)
	n, source, err := session.ReadFrom(response)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(payload) || !bytes.Equal(response[:n], payload) {
		t.Fatalf("echoed packet differs: got %d bytes, want %d", n, len(payload))
	}
	if source == nil || source.String() != target.String() {
		t.Fatalf("echoed source = %v, want %v", source, target)
	}
}
