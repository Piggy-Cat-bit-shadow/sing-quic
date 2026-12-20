package tuic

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

type r26TUICUDPEchoHandler struct{}

func (r26TUICUDPEchoHandler) NewConnectionEx(context.Context, net.Conn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
}

func (r26TUICUDPEchoHandler) NewPacketConnectionEx(_ context.Context, conn N.PacketConn, _ M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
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

func TestRound26TUICUDPModesEchoFragmentedDatagram(t *testing.T) {
	for _, udpStream := range []bool{false, true} {
		name := "native-datagram"
		if udpStream {
			name = "unidirectional-stream"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			serverTLS, clientTLS, err := testtls.NewLoopbackTLSPair()
			if err != nil {
				t.Fatal(err)
			}
			if udpStream {
				serverTLS.SetNextProtos([]string{"tuic"})
				clientTLS.SetNextProtos([]string{"tuic"})
			}
			packetConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer packetConn.Close()
			service, err := NewService[string](ServiceOptions{
				Context:     ctx,
				Logger:      logger.NOP(),
				TLSConfig:   serverTLS,
				Handler:     r26TUICUDPEchoHandler{},
				Heartbeat:   time.Hour,
				AuthTimeout: 3 * time.Second,
				UDPTimeout:  time.Minute,
			})
			if err != nil {
				t.Fatal(err)
			}
			userID := [16]byte{21, 22, 23, 24}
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
				UDPStream:     udpStream,
				Heartbeat:     time.Hour,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer client.CloseWithError(net.ErrClosed)
			session, err := client.ListenPacket(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer session.Close()
			payload := bytes.Repeat([]byte{0x35, 0x91, 0x17}, 1100)
			target := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353}
			if _, err = session.WriteTo(payload, target); err != nil {
				t.Fatal(err)
			}
			_ = session.SetReadDeadline(time.Now().Add(5 * time.Second))
			response := make([]byte, 4096)
			n, source, err := session.ReadFrom(response)
			if err != nil {
				t.Fatalf("read echoed %s packet: %v", name, err)
			}
			if n != len(payload) || !bytes.Equal(response[:n], payload) {
				t.Fatalf("echoed %s packet differs: got %d bytes, want %d", name, n, len(payload))
			}
			if source == nil || source.String() != target.String() {
				t.Fatalf("echoed %s source = %v, want %v", name, source, target)
			}
		})
	}
}
