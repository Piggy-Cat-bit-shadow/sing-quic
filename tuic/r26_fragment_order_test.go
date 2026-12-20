package tuic

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-quic/internal/testtls"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type r26StartedSession struct {
	destination M.Socksaddr
	conn        N.PacketConn
}

type r26CaptureStartHandler struct {
	started chan r26StartedSession
}

func (h *r26CaptureStartHandler) NewConnectionEx(context.Context, net.Conn, M.Socksaddr, M.Socksaddr, N.CloseHandlerFunc) {
}

func (h *r26CaptureStartHandler) NewPacketConnectionEx(_ context.Context, conn N.PacketConn, _ M.Socksaddr, destination M.Socksaddr, _ N.CloseHandlerFunc) {
	h.started <- r26StartedSession{destination: destination, conn: conn}
}

func r26TUICPacket(sessionID, packetID uint16, fragmentID, fragmentTotal uint8, address []byte, payload string) []byte {
	var packet bytes.Buffer
	packet.WriteByte(Version)
	packet.WriteByte(CommandPacket)
	_ = binary.Write(&packet, binary.BigEndian, sessionID)
	_ = binary.Write(&packet, binary.BigEndian, packetID)
	packet.WriteByte(fragmentTotal)
	packet.WriteByte(fragmentID)
	_ = binary.Write(&packet, binary.BigEndian, uint16(len(payload)))
	packet.Write(address)
	packet.WriteString(payload)
	return packet.Bytes()
}

func TestRound26TUICNonFirstFragmentDoesNotAuthorizeSession(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	serverTLS, rawTLS, err := testtls.NewLoopbackTLSPair()
	if err != nil {
		t.Fatal(err)
	}
	packetConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer packetConn.Close()
	handler := &r26CaptureStartHandler{started: make(chan r26StartedSession, 4)}
	service, err := NewService[string](ServiceOptions{
		Context:     ctx,
		Logger:      logger.NOP(),
		TLSConfig:   serverTLS,
		Handler:     handler,
		Heartbeat:   time.Hour,
		AuthTimeout: 3 * time.Second,
		UDPTimeout:  time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	userID := [16]byte{13, 14, 15, 16}
	service.UpdateUsers([]string{"u"}, [][16]byte{userID}, []string{"password"})
	if err := service.Start(packetConn); err != nil {
		t.Fatal(err)
	}
	defer service.Close()

	// A controlled raw QUIC peer lets the test choose UDP fragment order on the
	// wire. The client implementation always emits fragment 0 first.
	quicConn, err := quic.DialAddr(ctx, packetConn.LocalAddr().String(), rawTLS.Standard(), &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer quicConn.CloseWithError(0, "")
	authStream, err := quicConn.OpenUniStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	connectionState := quicConn.ConnectionState()
	token, err := connectionState.TLS.ExportKeyingMaterial(string(userID[:]), []byte("password"), 32)
	if err != nil {
		t.Fatal(err)
	}
	authRequest := make([]byte, 0, AuthenticateLen)
	authRequest = append(authRequest, Version, CommandAuthenticate)
	authRequest = append(authRequest, userID[:]...)
	authRequest = append(authRequest, token...)
	if _, err = authStream.Write(authRequest); err != nil {
		t.Fatal(err)
	}
	_ = authStream.Close()

	const sessionID = 42
	const packetID = 7
	noneAddress := []byte{0xff}
	targetAddress := []byte{0x01, 127, 0, 0, 1, 0x14, 0xe9}
	tail := r26TUICPacket(sessionID, packetID, 1, 2, noneAddress, "world")
	if err = quicConn.SendDatagram(tail); err != nil {
		t.Fatal(err)
	}
	select {
	case started := <-handler.started:
		t.Fatalf("non-first fragment started a UDP session before the packet was complete: destination=%v", started.destination)
	case <-time.After(150 * time.Millisecond):
	}

	head := r26TUICPacket(sessionID, packetID, 0, 2, targetAddress, "hello ")
	if err = quicConn.SendDatagram(head); err != nil {
		t.Fatal(err)
	}
	var started r26StartedSession
	select {
	case started = <-handler.started:
	case <-ctx.Done():
		t.Fatal("a complete fragmented packet did not start its UDP session")
	}
	target := M.ParseSocksaddr("127.0.0.1:5353")
	if started.destination != target {
		t.Fatalf("started destination = %v, want %v", started.destination, target)
	}
	packet := buf.NewPacket()
	defer packet.Release()
	_ = started.conn.SetReadDeadline(time.Now().Add(time.Second))
	gotDestination, err := started.conn.ReadPacket(packet)
	if err != nil {
		t.Fatal(err)
	}
	payload := append([]byte(nil), packet.Bytes()...)
	if gotDestination != target || string(payload) != "hello world" {
		t.Fatalf("first packet = (%v, %q), want (%v, %q)", gotDestination, payload, target, "hello world")
	}
	_ = started.conn.Close()
}
