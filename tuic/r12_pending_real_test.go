package tuic

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	qtls "github.com/sagernet/sing-quic"
	"github.com/sagernet/sing-quic/internal/testtls"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/stretchr/testify/require"
)

func TestRound12TUICOrphanCapacityOnRealAuthenticatedConnection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	serverTLS, rawTLS, err := testtls.NewLoopbackTLSPair()
	require.NoError(t, err)
	packetConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer packetConn.Close()
	handler := &r26CaptureStartHandler{started: make(chan r26StartedSession, 8)}
	service, err := NewService[string](ServiceOptions{
		Context:     ctx,
		Logger:      logger.NOP(),
		TLSConfig:   serverTLS,
		Handler:     handler,
		Heartbeat:   time.Hour,
		AuthTimeout: 3 * time.Second,
		UDPTimeout:  time.Minute,
	})
	require.NoError(t, err)
	userID := [16]byte{31, 32, 33, 34}
	service.UpdateUsers([]string{"u"}, [][16]byte{userID}, []string{"password"})
	listener, err := qtls.Listen(packetConn, service.tlsConfig, service.quicConfig)
	require.NoError(t, err)
	defer listener.Close()
	accepted := make(chan *quic.Conn, 1)
	go func() {
		connection, acceptErr := listener.Accept(ctx)
		if acceptErr == nil {
			accepted <- connection
		}
	}()
	quicConn, err := quic.DialAddr(ctx, packetConn.LocalAddr().String(), rawTLS.Standard(), &quic.Config{EnableDatagrams: true})
	require.NoError(t, err)
	defer quicConn.CloseWithError(0, "")
	serverConn := <-accepted
	session := &serverSession[string]{
		Service:         service,
		ctx:             ctx,
		quicConn:        serverConn,
		connDone:        make(chan struct{}),
		authDone:        make(chan struct{}),
		udpConnMap:      make(map[uint16]*udpPacketConn),
		fragmentBudget:  newUDPConnectionFragmentBudget(),
		pendingBudget:   newUDPFragmentBudget(maxPendingTUICBytesPerConnection, maxPendingTUICFragmentsPerConnection, 0),
		pendingMessages: make(map[uint16][]*udpMessage),
		pendingExpires:  make(map[uint16]time.Time),
		pendingTTL:      5 * time.Second,
	}
	session.handle()
	defer func() { session.closeWithError(net.ErrClosed) }()

	authStream, err := quicConn.OpenUniStreamSync(ctx)
	require.NoError(t, err)
	connectionState := quicConn.ConnectionState()
	token, err := connectionState.TLS.ExportKeyingMaterial(string(userID[:]), []byte("password"), 32)
	require.NoError(t, err)
	authRequest := make([]byte, 0, AuthenticateLen)
	authRequest = append(authRequest, Version, CommandAuthenticate)
	authRequest = append(authRequest, userID[:]...)
	authRequest = append(authRequest, token...)
	_, err = authStream.Write(authRequest)
	require.NoError(t, err)
	require.NoError(t, authStream.Close())
	select {
	case <-session.authDone:
	case <-ctx.Done():
		t.Fatal("raw TUIC client did not authenticate")
	}

	payload := bytes.Repeat([]byte{0x5a}, 1024)
	expectedPendingFragments := maxPendingTUICBytesPerConnection / len(payload)
	sendDatagram := func(packet []byte) {
		for {
			sendErr := quicConn.SendDatagram(packet)
			if sendErr == nil {
				return
			}
			select {
			case <-ctx.Done():
				t.Fatalf("send datagram: %v", sendErr)
			case <-time.After(time.Millisecond):
			}
		}
	}
	const firstBurst = 1400
	for i := 0; i < firstBurst; i++ {
		sendDatagram(r26TUICPacket(uint16(i), 1, 1, 2, []byte{0xff}, string(payload)))
		if i%4 == 0 {
			time.Sleep(time.Millisecond)
		}
	}
	require.Eventually(t, func() bool {
		session.pendingAccess.Lock()
		defer session.pendingAccess.Unlock()
		return session.pendingFragments == expectedPendingFragments
	}, 10*time.Second, 20*time.Millisecond,
		"real orphan burst must stop at the connection fragment/byte budget")
	session.pendingAccess.Lock()
	require.Equal(t, maxPendingTUICBytesPerConnection, session.pendingBytes)
	require.Equal(t, expectedPendingFragments, session.pendingFragments)
	session.pendingAccess.Unlock()
	bytesUsed, fragments, _ := session.pendingBudget.usage()
	require.Equal(t, maxPendingTUICBytesPerConnection, bytesUsed)
	require.Equal(t, expectedPendingFragments, fragments)

	// Keep the same authenticated connection alive and keep sending orphans:
	// the cache must stay at the plateau, not grow with more session IDs.
	for i := firstBurst; i < firstBurst+200; i++ {
		sendDatagram(r26TUICPacket(uint16(i), 1, 1, 2, []byte{0xff}, string(payload)))
	}
	time.Sleep(100 * time.Millisecond)
	session.pendingAccess.Lock()
	require.Equal(t, expectedPendingFragments, session.pendingFragments)
	require.Equal(t, maxPendingTUICBytesPerConnection, session.pendingBytes)
	require.LessOrEqual(t, len(session.pendingMessages), maxPendingTUICFragmentsPerConnection)
	session.pendingAccess.Unlock()
	select {
	case started := <-handler.started:
		t.Fatalf("an orphan fragment created a UDP session at destination %v", started.destination)
	default:
	}

	// Stop sending: the cache must expire by its own timer, with no further packet.
	session.pendingAccess.Lock()
	expireAt := time.Now().Add(100 * time.Millisecond)
	for id := range session.pendingExpires {
		session.pendingExpires[id] = expireAt
	}
	session.schedulePendingLocked()
	session.pendingAccess.Unlock()
	require.Eventually(t, func() bool {
		session.pendingAccess.Lock()
		defer session.pendingAccess.Unlock()
		return session.pendingFragments == 0 && len(session.pendingMessages) == 0
	}, 5*time.Second, 20*time.Millisecond,
		"orphan cache must shrink to zero after the sender stops")
	bytesUsed, fragments, _ = session.pendingBudget.usage()
	require.Zero(t, bytesUsed)
	require.Zero(t, fragments)

	// Legitimate out-of-order reassembly still works after the attack state expires.
	const goodSession = 7777
	targetAddress := []byte{0x01, 127, 0, 0, 1, 0x14, 0xe9}
	sendDatagram(r26TUICPacket(goodSession, 9, 1, 2, []byte{0xff}, "world"))
	sendDatagram(r26TUICPacket(goodSession, 9, 0, 2, targetAddress, "hello "))
	var started r26StartedSession
	select {
	case started = <-handler.started:
	case <-ctx.Done():
		t.Fatal("legitimate out-of-order TUIC packet did not start a session")
	}
	target := M.ParseSocksaddr("127.0.0.1:5353")
	require.Equal(t, target, started.destination)
	packet := buf.NewPacket()
	defer packet.Release()
	require.NoError(t, started.conn.SetReadDeadline(time.Now().Add(2*time.Second)))
	gotDestination, err := started.conn.ReadPacket(packet)
	require.NoError(t, err)
	require.Equal(t, target, gotDestination)
	require.Equal(t, "hello world", string(packet.Bytes()))
	_ = started.conn.Close()

	lateOrphan := r12TUICPendingMessage(8888, []byte("late orphan"))
	session.handleUDPMessage(lateOrphan, false)
	session.pendingAccess.Lock()
	require.Equal(t, 1, session.pendingFragments)
	session.pendingAccess.Unlock()
	session.closeWithError(net.ErrClosed)
	session.pendingAccess.Lock()
	require.Zero(t, session.pendingFragments)
	require.Empty(t, session.pendingMessages)
	require.False(t, lateOrphan.referenced)
	session.pendingAccess.Unlock()
	bytesUsed, fragments, _ = session.pendingBudget.usage()
	require.Zero(t, bytesUsed)
	require.Zero(t, fragments)
}
