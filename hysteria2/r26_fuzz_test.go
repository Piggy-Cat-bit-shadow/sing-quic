package hysteria2

import (
	"net"
	"testing"
)

func FuzzRound26Hysteria2Decoders(f *testing.F) {
	f.Add([]byte{
		0, 0, 0, 1, 0, 7, 0, 1, 9, '1', '2', '7', '.', '0', '.', '0', '.', '1', ':', '5', '3', 'x',
	}, []byte("password"), []byte{0x80, 1, 0x20, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8})
	f.Fuzz(func(t *testing.T, data, key, frame []byte) {
		if len(data) > 4096 {
			data = data[:4096]
		}
		if len(key) > 64 {
			key = key[:64]
		}
		if len(frame) > 4096 {
			frame = frame[:4096]
		}
		message := allocMessage()
		err := decodeUDPMessage(message, data)
		if err != nil {
			message.releaseMessage()
		} else {
			message.releaseMessage()
		}
		salamander := NewSalamanderCodec(key)
		_, _ = salamander.Decode(append([]byte(nil), frame...), nil)
		if len(key) > 0 && len(frame) >= geckoHeaderLen {
			gecko := NewGeckoCodec(key, 512, 2048)
			_, _ = gecko.Decode(append([]byte(nil), frame...), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1})
		}
	})
}
