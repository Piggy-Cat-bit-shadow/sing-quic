package protocol

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/sagernet/quic-go/quicvarint"
	"github.com/sagernet/sing/common/buf"
)

// The default allocator recycles pooled storage without clearing it. Marking
// every allocation with a non-zero byte makes padding left unwritten by
// WriteTCPResponse observable.
const tcpResponsePoisonByte = 0xA5

type tcpResponsePoisonAllocator struct {
	gets int
	puts int
}

func (a *tcpResponsePoisonAllocator) Get(size int) []byte {
	a.gets++
	data := make([]byte, size)
	for i := range data {
		data[i] = tcpResponsePoisonByte
	}
	return data
}

func (a *tcpResponsePoisonAllocator) Put([]byte) error {
	a.puts++
	return nil
}

func installTCPResponsePoisonAllocator(t *testing.T) *tcpResponsePoisonAllocator {
	t.Helper()
	previous := buf.DefaultAllocator
	allocator := &tcpResponsePoisonAllocator{}
	buf.DefaultAllocator = allocator
	t.Cleanup(func() {
		buf.DefaultAllocator = previous
	})
	return allocator
}

func restoreTCPResponsePadding(t *testing.T) {
	t.Helper()
	previous := tcpResponsePadding
	t.Cleanup(func() {
		tcpResponsePadding = previous
	})
}

type decodedTCPResponse struct {
	ok      bool
	message string
	padding []byte
	payload []byte
}

func decodeTCPResponse(t *testing.T, response *buf.Buffer) decodedTCPResponse {
	t.Helper()
	data := response.Bytes()
	if len(data) == 0 {
		t.Fatal("response is empty")
	}
	if data[0] != 0 && data[0] != 1 {
		t.Fatalf("unexpected status byte %#02x", data[0])
	}
	reader := bytes.NewReader(data[1:])
	variantReader := quicvarint.NewReader(reader)
	messageLen, err := quicvarint.Read(variantReader)
	if err != nil {
		t.Fatalf("read message length: %v", err)
	}
	if messageLen > MaxMessageLength {
		t.Fatalf("message length %d exceeds %d", messageLen, MaxMessageLength)
	}
	message := make([]byte, messageLen)
	if _, err = io.ReadFull(reader, message); err != nil {
		t.Fatalf("read message: %v", err)
	}
	paddingLen, err := quicvarint.Read(variantReader)
	if err != nil {
		t.Fatalf("read padding length: %v", err)
	}
	if paddingLen > MaxPaddingLength {
		t.Fatalf("padding length %d exceeds %d", paddingLen, MaxPaddingLength)
	}
	padding := make([]byte, paddingLen)
	if _, err = io.ReadFull(reader, padding); err != nil {
		t.Fatalf("read padding: %v", err)
	}
	payload, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("read payload: %v", err)
	}
	return decodedTCPResponse{
		ok:      data[0] == 0,
		message: string(message),
		padding: padding,
		payload: payload,
	}
}

func checkTCPResponsePaddingIsZero(t *testing.T, padding []byte) {
	t.Helper()
	for i, value := range padding {
		if value != 0 {
			t.Fatalf("padding byte %d = %#02x, want 0x00 (stale buffer contents leaked)", i, value)
		}
	}
}

func TestWriteTCPResponseZeroPaddingAcrossLengths(t *testing.T) {
	allocator := installTCPResponsePoisonAllocator(t)
	restoreTCPResponsePadding(t)

	payload := []byte{0x00, 0xA5, 0x5A, 0xFF, 0x11, 0x22, 0x33, 0x44}
	// Include zero, both sides of QUIC varint length boundaries, and the
	// client's padding limit.
	for _, paddingLen := range []int{0, 1, 2, 63, 64, 127, 128, 255, 256, 512, 1023, 1024, 2048, 4095, 4096} {
		tcpResponsePadding = padding{Min: paddingLen, Max: paddingLen + 1}
		for _, ok := range []bool{true, false} {
			t.Run(fmt.Sprintf("paddingLen=%d/ok=%t", paddingLen, ok), func(t *testing.T) {
				message := "hysteria2 response"
				if !ok {
					message = "error"
				}
				getsBefore, putsBefore := allocator.gets, allocator.puts
				response := WriteTCPResponse(ok, message, payload)
				decoded := decodeTCPResponse(t, response)
				if decoded.ok != ok {
					t.Fatalf("status ok = %t, want %t", decoded.ok, ok)
				}
				if decoded.message != message {
					t.Fatalf("message = %q, want %q", decoded.message, message)
				}
				if len(decoded.padding) != paddingLen {
					t.Fatalf("padding length = %d, want %d", len(decoded.padding), paddingLen)
				}
				checkTCPResponsePaddingIsZero(t, decoded.padding)
				if !bytes.Equal(decoded.payload, payload) {
					t.Fatalf("payload = %x, want %x", decoded.payload, payload)
				}
				wantLen := 1 + quicvarint.Len(uint64(len(message))) + len(message) +
					quicvarint.Len(uint64(paddingLen)) + paddingLen + len(payload)
				if response.Len() != wantLen {
					t.Fatalf("response length = %d, want %d", response.Len(), wantLen)
				}
				if allocator.gets != getsBefore+1 {
					t.Fatal("WriteTCPResponse did not allocate from the poisoned test allocator")
				}
				response.Release()
				if allocator.puts != putsBefore+1 {
					t.Fatal("response was not returned to the poisoned test allocator")
				}
			})
		}
	}
}

func TestWriteTCPResponseZeroPaddingDefaultRange(t *testing.T) {
	installTCPResponsePoisonAllocator(t)

	payload := []byte{0xA5, 0x00, 0x5A}
	for i := 0; i < 32; i++ {
		response := WriteTCPResponse(i%2 == 0, "message", payload)
		decoded := decodeTCPResponse(t, response)
		if len(decoded.padding) < tcpResponsePadding.Min || len(decoded.padding) >= tcpResponsePadding.Max {
			t.Fatalf("padding length %d outside default range [%d, %d)", len(decoded.padding), tcpResponsePadding.Min, tcpResponsePadding.Max)
		}
		checkTCPResponsePaddingIsZero(t, decoded.padding)
		if !bytes.Equal(decoded.payload, payload) {
			t.Fatalf("payload = %x, want %x", decoded.payload, payload)
		}
		response.Release()
	}
}

func TestWriteTCPResponseZeroPaddingTruncatedMessage(t *testing.T) {
	installTCPResponsePoisonAllocator(t)
	restoreTCPResponsePadding(t)
	tcpResponsePadding = padding{Min: 128, Max: 129}

	message := strings.Repeat("m", MaxMessageLength+16)
	payload := []byte{0xA5, 0x01}
	response := WriteTCPResponse(false, message, payload)
	decoded := decodeTCPResponse(t, response)
	if decoded.ok {
		t.Fatal("status ok = true, want false")
	}
	if decoded.message != message[:MaxMessageLength] {
		t.Fatalf("message was not truncated to %d bytes", MaxMessageLength)
	}
	if len(decoded.padding) != 128 {
		t.Fatalf("padding length = %d, want 128", len(decoded.padding))
	}
	checkTCPResponsePaddingIsZero(t, decoded.padding)
	if !bytes.Equal(decoded.payload, payload) {
		t.Fatalf("payload = %x, want %x", decoded.payload, payload)
	}
	response.Release()
}

// tcpResponseReuseAllocator returns the same backing storage whenever it is
// large enough, mirroring pooled buffer reuse deterministically.
type tcpResponseReuseAllocator struct {
	storage []byte
	gets    int
	puts    int
}

func (a *tcpResponseReuseAllocator) Get(size int) []byte {
	a.gets++
	if cap(a.storage) < size {
		a.storage = make([]byte, size)
		for i := range a.storage {
			a.storage[i] = tcpResponsePoisonByte
		}
	}
	return a.storage[:size]
}

func (a *tcpResponseReuseAllocator) Put(data []byte) error {
	a.puts++
	a.storage = data[:cap(data)]
	return nil
}

func TestWriteTCPResponseZeroPaddingReusedBuffer(t *testing.T) {
	previousAllocator := buf.DefaultAllocator
	allocator := &tcpResponseReuseAllocator{}
	buf.DefaultAllocator = allocator
	t.Cleanup(func() {
		buf.DefaultAllocator = previousAllocator
	})
	restoreTCPResponsePadding(t)

	// Allocate a buffer, poison all of it to represent stale contents from an
	// earlier occupant, then reset and return it to the allocator.
	tcpResponsePadding = padding{Min: 512, Max: 513}
	primed := WriteTCPResponse(true, "primed", []byte{0x01, 0x02, 0x03})
	for i := range primed.Bytes() {
		primed.Bytes()[i] = tcpResponsePoisonByte
	}
	primed.Reset()
	primed.Release()
	if allocator.puts != 1 {
		t.Fatal("primed response was not returned to the test allocator")
	}

	// The next response has shorter padding and reuses the poisoned storage.
	// Extend would expose the old bytes; the padding must be zero-filled.
	tcpResponsePadding = padding{Min: 17, Max: 18}
	response := WriteTCPResponse(false, "short", []byte{0x10, 0x20})
	if allocator.gets != 2 {
		t.Fatal("reused-buffer response did not allocate from the test allocator")
	}
	decoded := decodeTCPResponse(t, response)
	if decoded.ok {
		t.Fatal("status ok = true, want false")
	}
	if decoded.message != "short" {
		t.Fatalf("message = %q, want %q", decoded.message, "short")
	}
	if len(decoded.padding) != 17 {
		t.Fatalf("padding length = %d, want 17", len(decoded.padding))
	}
	checkTCPResponsePaddingIsZero(t, decoded.padding)
	if !bytes.Equal(decoded.payload, []byte{0x10, 0x20}) {
		t.Fatalf("payload = %x, want 1020", decoded.payload)
	}
	response.Release()
}
