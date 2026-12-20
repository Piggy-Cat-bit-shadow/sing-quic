package hysteria2

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-quic/internal/testtls"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

func TestRound26GeckoMaximumFrameFitsClientReceiveBuffer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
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
		Context:            ctx,
		Logger:             logger.NOP(),
		TLSConfig:          serverTLS,
		Handler:            handler,
		UDPTimeout:         time.Minute,
		GeckoPassword:      "gecko-password",
		GeckoMinPacketSize: 512,
		GeckoMaxPacketSize: 2048,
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
		Context:            ctx,
		Dialer:             r26Hysteria2Dialer{},
		Logger:             logger.NOP(),
		ServerAddress:      M.SocksaddrFromNet(packetConn.LocalAddr()),
		Password:           "password",
		TLSConfig:          clientTLS,
		GeckoPassword:      "gecko-password",
		GeckoMinPacketSize: 512,
		GeckoMaxPacketSize: 2048,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseWithError(net.ErrClosed)
	conn, err := client.DialConn(ctx, M.ParseSocksaddr("127.0.0.1:9"))
	if err != nil {
		t.Fatalf("dial with the accepted 2048-byte Gecko frame ceiling: %v", err)
	}
	defer conn.Close()
	if _, err = conn.Write([]byte("question")); err != nil {
		t.Fatal(err)
	}
	closeWriter := any(conn).(interface{ CloseWrite() error })
	if err = closeWriter.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	response, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	if string(response) != "reply:question" {
		t.Fatalf("response = %q, want %q", response, "reply:question")
	}
	if err = <-handler.done; err != nil {
		t.Fatal(err)
	}
}

func TestRound26GeckoPacketConnReadsFrameLargerThanQuicBuffer(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	const password = "gecko-password"
	codec := NewGeckoCodec([]byte(password), 512, 2048)
	wrapped := NewGeckoConn(client, []byte(password), 512, 2048)
	payload := bytes.Repeat([]byte{0x5a}, 1200)
	payload[0] = 0xc0 // long-header shape: this packet is fragmented into Gecko frames.
	var frames [][]byte
	for attempt := 0; attempt < 64; attempt++ {
		frames = frames[:0]
		if err = codec.Encode(payload, func(datagram []byte) error {
			frames = append(frames, append([]byte(nil), datagram...))
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		largest := 0
		for _, frame := range frames {
			if len(frame) > largest {
				largest = len(frame)
			}
		}
		if largest > 1472 {
			break
		}
		if attempt == 63 {
			t.Fatal("could not produce an oversize Gecko frame for the test")
		}
	}
	for _, frame := range frames {
		if _, err = server.WriteTo(frame, client.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	readBuffer := make([]byte, 1472)
	n, _, err := wrapped.ReadFrom(readBuffer)
	if err != nil {
		t.Fatalf("ReadFrom short quic-go buffer: %v", err)
	}
	if n != len(payload) || !bytes.Equal(readBuffer[:n], payload) {
		t.Fatalf("decoded packet length %d (want %d), equal=%v", n, len(payload), bytes.Equal(readBuffer[:n], payload))
	}
}
