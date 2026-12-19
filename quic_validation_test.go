package qtls

import (
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/stretchr/testify/require"
)

// ApplyQUICOptions used to silently narrow the two int packet sizes to uint16:
// 65536 became 0 (the library default / no ceiling), a negative value was
// ignored, and a ceiling above 65535 was clamped. Those values are rejected at
// the owning layer now and a rejected option set leaves the config untouched.
func TestApplyQUICOptionsRejectsInvalidValuesWithoutMutatingConfig(t *testing.T) {
	cases := []struct {
		name      string
		options   QUICOptions
		wantField string
	}{
		{"negative initial", QUICOptions{InitialPacketSize: -1}, "initial_packet_size"},
		{"initial below QUIC minimum", QUICOptions{InitialPacketSize: 1199}, "initial_packet_size"},
		{"initial wraps uint16", QUICOptions{InitialPacketSize: 65536}, "initial_packet_size"},
		{"initial above uint16", QUICOptions{InitialPacketSize: 70000}, "initial_packet_size"},
		{"negative ceiling", QUICOptions{InitialPacketSizeCeiling: -1}, "initial_packet_size_ceiling"},
		{"ceiling below QUIC minimum", QUICOptions{InitialPacketSizeCeiling: 1100}, "initial_packet_size_ceiling"},
		{"ceiling wraps uint16", QUICOptions{InitialPacketSizeCeiling: 65536}, "initial_packet_size_ceiling"},
		{"ceiling above uint16 is not clamped", QUICOptions{InitialPacketSizeCeiling: 70000}, "initial_packet_size_ceiling"},
		{"negative stream limit", QUICOptions{MaxConcurrentStreams: -1}, "max_concurrent_streams"},
		{"negative idle timeout", QUICOptions{IdleTimeout: -time.Second}, "idle_timeout"},
		{"negative keepalive", QUICOptions{KeepAlivePeriod: -time.Second}, "keep_alive_period"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			config := &quic.Config{
				InitialPacketSize:          1232,
				InitialPacketSizeCeiling:   1400,
				DisablePathMTUDiscovery:    true,
				KeepAlivePeriod:            time.Second,
				MaxIdleTimeout:             2 * time.Second,
				MaxIncomingStreams:         5,
				InitialStreamReceiveWindow: 1 << 20,
				MaxStreamReceiveWindow:     2 << 20,
			}
			before := *config
			err := ValidateQUICOptions(testCase.options)
			require.Error(t, err)
			require.Contains(t, err.Error(), testCase.wantField)
			ApplyQUICOptions(config, testCase.options)
			require.Equal(t, before, *config,
				"a rejected option set must not partially mutate the config")
		})
	}
}

// 0 keeps its meaning of unset / library default; 1200 and 65535 are the
// representable boundaries and are accepted verbatim. quic-go may clamp its
// own runtime copy later (InitialPacketSize above MaxPacketBufferSize), but
// that is the library's rule, not a reason to reject an in-range option here.
func TestApplyQUICOptionsAcceptsBoundaryPacketSizes(t *testing.T) {
	for _, value := range []int{0, 1200, 65535} {
		config := &quic.Config{}
		ApplyQUICOptions(config, QUICOptions{
			InitialPacketSize:        value,
			InitialPacketSizeCeiling: value,
		})
		require.EqualValues(t, value, config.InitialPacketSize, "initial size %d", value)
		require.EqualValues(t, value, config.InitialPacketSizeCeiling, "initial ceiling %d", value)
	}
}

// Enumerate every non-window field ApplyQUICOptions writes, one field at a
// time, so "the option exists" cannot stand in for "the option reached the
// quic-go config".
func TestApplyQUICOptionsWritesEveryField(t *testing.T) {
	config := &quic.Config{
		KeepAlivePeriod:    time.Second,
		MaxIdleTimeout:     2 * time.Second,
		MaxIncomingStreams: 3,
		ChromeParrot:       true,
	}
	ApplyQUICOptions(config, QUICOptions{
		IdleTimeout:                    11 * time.Second,
		KeepAlivePeriod:                3 * time.Second,
		InitialStreamReceiveWindow:     1 << 20,
		MaxStreamReceiveWindow:         8 << 20,
		InitialConnectionReceiveWindow: 12 << 20,
		MaxConnectionReceiveWindow:     20 << 20,
		MaxConcurrentStreams:           37,
		InitialPacketSize:              1232,
		InitialPacketSizeCeiling:       1300,
		DisablePathMTUDiscovery:        true,
	})
	require.Equal(t, 11*time.Second, config.MaxIdleTimeout, "idle timeout maps to MaxIdleTimeout")
	require.Equal(t, 3*time.Second, config.KeepAlivePeriod)
	require.EqualValues(t, 1<<20, config.InitialStreamReceiveWindow)
	require.EqualValues(t, 8<<20, config.MaxStreamReceiveWindow)
	require.EqualValues(t, 12<<20, config.InitialConnectionReceiveWindow)
	require.EqualValues(t, 20<<20, config.MaxConnectionReceiveWindow)
	require.EqualValues(t, 37, config.MaxIncomingStreams)
	require.EqualValues(t, 1232, config.InitialPacketSize)
	require.EqualValues(t, 1300, config.InitialPacketSizeCeiling)
	require.True(t, config.DisablePathMTUDiscovery)
	require.True(t, config.ChromeParrot, "ApplyQUICOptions must not clear the client's fingerprint flag")
}

// A zero value is "say nothing": the preset or platform-derived value is kept.
func TestApplyQUICOptionsZeroValuesLeavePresetsAlone(t *testing.T) {
	config := &quic.Config{
		KeepAlivePeriod:         time.Second,
		MaxIdleTimeout:          2 * time.Second,
		MaxIncomingStreams:      3,
		InitialPacketSize:       1232,
		DisablePathMTUDiscovery: true,
	}
	ApplyQUICOptions(config, QUICOptions{})
	require.Equal(t, time.Second, config.KeepAlivePeriod)
	require.Equal(t, 2*time.Second, config.MaxIdleTimeout)
	require.EqualValues(t, 3, config.MaxIncomingStreams)
	require.EqualValues(t, 1232, config.InitialPacketSize)
	require.True(t, config.DisablePathMTUDiscovery)
}
