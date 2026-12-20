package hysteria

import "testing"

func FuzzRound26HysteriaDecodeUDPMessage(f *testing.F) {
	f.Add([]byte{
		0, 0, 0, 1, 0, 9, '1', '2', '7', '.', '0', '.', '0', '.', '1', 0, 53, 0, 7, 0, 1, 0, 0, 0, 4, 'd', 'a', 't', 'a',
	})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65535 {
			data = data[:65535]
		}
		message := allocMessage()
		err := decodeUDPMessage(message, data)
		if err != nil {
			message.releaseMessage()
		} else {
			message.releaseMessage()
		}
	})
}
