package hysteria

import (
	"bytes"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestXPlusCodecRoundTripAndShortDatagrams(t *testing.T) {
	codec := NewXPlusCodec([]byte("xplus-password"))
	for _, payload := range [][]byte{{0x01}, {0xc0, 0, 0, 0, 1}, bytes.Repeat([]byte{0x5a}, 1452)} {
		var wire []byte
		err := codec.Encode(payload, func(datagram []byte) error {
			wire = append([]byte(nil), datagram...)
			return nil
		})
		require.NoError(t, err)
		require.Greater(t, len(wire), xplusSaltLen)
		decoded, ok := codec.Decode(append([]byte(nil), wire...), nil)
		require.True(t, ok)
		require.Equal(t, payload, decoded)
	}
	for size := 0; size <= xplusSaltLen; size++ {
		_, ok := codec.Decode(make([]byte, size), nil)
		require.False(t, ok, "runt datagram %d must be rejected", size)
	}
}

func TestXPlusClientConnWireRoundTrip(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer server.Close()
	clientRaw, err := net.DialUDP("udp4", nil, server.LocalAddr().(*net.UDPAddr))
	require.NoError(t, err)
	defer clientRaw.Close()
	client := NewXPlusClientConn(clientRaw, []byte("xplus-password"))
	codec := NewXPlusCodec([]byte("xplus-password"))
	payload := bytes.Repeat([]byte{0x42, 0x17}, 600)

	writeErr := make(chan error, 1)
	go func() {
		n, writeNErr := client.Write(payload)
		if writeNErr == nil && n != len(payload) {
			writeNErr = net.ErrClosed
		}
		writeErr <- writeNErr
	}()
	raw := make([]byte, xplusSaltLen+len(payload)+64)
	_ = server.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, peerAddr, err := server.ReadFrom(raw)
	require.NoError(t, err)
	require.NoError(t, <-writeErr)
	decoded, ok := codec.Decode(raw[:n], nil)
	require.True(t, ok)
	require.Equal(t, payload, decoded)

	require.NoError(t, codec.Encode(payload, func(datagram []byte) error {
		_, writeToErr := server.WriteTo(datagram, peerAddr)
		return writeToErr
	}))
	_ = clientRaw.SetReadDeadline(time.Now().Add(5 * time.Second))
	readBuffer := make([]byte, xplusSaltLen+len(payload))
	n, err = client.Read(readBuffer)
	require.NoError(t, err)
	require.Equal(t, len(payload), n)
	require.Equal(t, payload, readBuffer[:n])
}

func TestXPlusCodecConcurrentEncode(t *testing.T) {
	codec := NewXPlusCodec([]byte("xplus-password"))
	payload := bytes.Repeat([]byte{0x33}, 1000)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := codec.Encode(payload, func(datagram []byte) error {
				decoded, ok := codec.Decode(append([]byte(nil), datagram...), nil)
				require.True(t, ok)
				require.Equal(t, payload, decoded)
				return nil
			})
			require.NoError(t, err)
		}()
	}
	wg.Wait()
}
