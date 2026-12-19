package hysteria

import (
	"testing"
	"time"

	qtls "github.com/sagernet/sing-quic"
	"github.com/sagernet/sing-quic/internal/testtls"
	"github.com/stretchr/testify/require"
)

// The QUIC options are narrowed by sing-quic (int -> uint16 for the two packet
// sizes), so an unrepresentable value must fail at the constructor instead of
// wrapping to zero or being ignored by ApplyQUICOptions.
func TestHysteriaConstructorsRejectInvalidQUICOptions(t *testing.T) {
	cases := []struct {
		name      string
		options   qtls.QUICOptions
		wantField string
	}{
		{"initial negative", qtls.QUICOptions{InitialPacketSize: -1}, "initial_packet_size"},
		{"initial below minimum", qtls.QUICOptions{InitialPacketSize: 1199}, "initial_packet_size"},
		{"initial wraps at 65536", qtls.QUICOptions{InitialPacketSize: 65536}, "initial_packet_size"},
		{"ceiling negative", qtls.QUICOptions{InitialPacketSizeCeiling: -1}, "initial_packet_size_ceiling"},
		{"ceiling below minimum", qtls.QUICOptions{InitialPacketSizeCeiling: 1199}, "initial_packet_size_ceiling"},
		{"ceiling wraps at 65536", qtls.QUICOptions{InitialPacketSizeCeiling: 65536}, "initial_packet_size_ceiling"},
		{"negative streams", qtls.QUICOptions{MaxConcurrentStreams: -1}, "max_concurrent_streams"},
		{"negative idle timeout", qtls.QUICOptions{IdleTimeout: -time.Second}, "idle_timeout"},
		{"negative keepalive", qtls.QUICOptions{KeepAlivePeriod: -time.Second}, "keep_alive_period"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name+"/client", func(t *testing.T) {
			_, err := NewClient(ClientOptions{
				QUICOptions: testCase.options,
				TLSConfig:   &testtls.Config{},
				SendBPS:     MbpsToBps,
				ReceiveBPS:  MbpsToBps,
			})
			require.Error(t, err)
			require.Contains(t, err.Error(), testCase.wantField)
		})
		t.Run(testCase.name+"/service", func(t *testing.T) {
			_, err := NewService[int](ServiceOptions{
				QUICOptions: testCase.options,
				TLSConfig:   &testtls.Config{},
				SendBPS:     MbpsToBps,
				ReceiveBPS:  MbpsToBps,
			})
			require.Error(t, err)
			require.Contains(t, err.Error(), testCase.wantField)
		})
	}
}

func TestHysteriaConstructorsAcceptBoundaryQUICOptions(t *testing.T) {
	for _, size := range []int{0, 1200, 65535} {
		options := qtls.QUICOptions{
			InitialPacketSize:        size,
			InitialPacketSizeCeiling: size,
			MaxConcurrentStreams:     7,
			IdleTimeout:              2 * time.Second,
			KeepAlivePeriod:          time.Second,
			DisablePathMTUDiscovery:  true,
		}
		client, err := NewClient(ClientOptions{
			QUICOptions: options,
			TLSConfig:   &testtls.Config{},
			SendBPS:     MbpsToBps,
			ReceiveBPS:  MbpsToBps,
		})
		require.NoError(t, err, "client size %d", size)
		require.EqualValues(t, size, client.quicConfig.InitialPacketSize)
		require.EqualValues(t, size, client.quicConfig.InitialPacketSizeCeiling)
		require.EqualValues(t, 7, client.quicConfig.MaxIncomingStreams)
		require.Equal(t, 2*time.Second, client.quicConfig.MaxIdleTimeout)
		require.Equal(t, time.Second, client.quicConfig.KeepAlivePeriod)
		require.True(t, client.quicConfig.DisablePathMTUDiscovery)

		service, err := NewService[int](ServiceOptions{
			QUICOptions: options,
			TLSConfig:   &testtls.Config{},
			SendBPS:     MbpsToBps,
			ReceiveBPS:  MbpsToBps,
		})
		require.NoError(t, err, "service size %d", size)
		require.EqualValues(t, size, service.quicConfig.InitialPacketSize)
		require.EqualValues(t, size, service.quicConfig.InitialPacketSizeCeiling)
		require.EqualValues(t, 7, service.quicConfig.MaxIncomingStreams)
	}
}
