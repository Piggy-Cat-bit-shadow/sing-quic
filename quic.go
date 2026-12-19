package qtls

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"net"
	"net/http"
	"syscall"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"
)

type QUICOptions struct {
	IdleTimeout             time.Duration
	KeepAlivePeriod         time.Duration
	StreamReceiveWindow     uint64
	ConnectionReceiveWindow uint64
	// InitialStreamReceiveWindow / MaxStreamReceiveWindow, and the connection pair below, let a
	// caller state the two receive windows SEPARATELY: the initial one is flow-control credit
	// granted in the handshake and therefore bounds what a peer may put in flight against an
	// application that is not reading; the maximum is only a local auto-tuning ceiling and is
	// never advertised.
	//
	// StreamReceiveWindow / ConnectionReceiveWindow keep their exact previous meaning: ONE value
	// for both windows of that level. They WIN when non-zero, because they are the operator's
	// explicit configuration and must not be reinterpreted here; the split fields only fill a
	// window the legacy field left alone. That ordering is what makes this addition invisible to
	// every existing caller.
	InitialStreamReceiveWindow     uint64
	MaxStreamReceiveWindow         uint64
	InitialConnectionReceiveWindow uint64
	MaxConnectionReceiveWindow     uint64
	MaxConcurrentStreams           int
	InitialPacketSize              int
	// InitialPacketSizeCeiling is the largest UDP payload this connection may put
	// on the wire, when the caller has PROVED the path cannot carry more.
	//
	// It is separate from InitialPacketSize because the two are different kinds of
	// statement: InitialPacketSize is a preference the QUIC implementation may
	// legitimately replace (ChromeParrot pins a fingerprint size), while a ceiling
	// describes the tunnel underneath and must survive every replacement.
	//
	// 0 means no ceiling. A non-zero value must be in [1200, 65535]:
	// ValidateQUICOptions rejects a value below the QUIC minimum instead of
	// raising it (a path that cannot carry a 1200-byte Initial packet cannot
	// carry a QUIC handshake at all, and the caller must name that tunnel) and
	// rejects a value that would wrap when narrowed to uint16 instead of
	// clamping it.
	InitialPacketSizeCeiling int
	DisablePathMTUDiscovery  bool
}

type Config interface {
	Dial(ctx context.Context, conn net.Conn, config *quic.Config) (*quic.Conn, error)
	DialEarly(ctx context.Context, conn net.Conn, config *quic.Config) (*quic.Conn, error)
	CreateTransport(conn net.Conn, quicConnPtr **quic.Conn, quicConfig *quic.Config) http.RoundTripper
	CreatePacketTransport(conn net.PacketConn, remoteAddr net.Addr, quicConnPtr **quic.Conn, quicConfig *quic.Config) http.RoundTripper
}

type ServerConfig interface {
	Listen(conn net.PacketConn, config *quic.Config) (Listener, error)
	ListenEarly(conn net.PacketConn, config *quic.Config) (EarlyListener, error)
	ConfigureHTTP3()
}

type Listener interface {
	Accept(ctx context.Context) (*quic.Conn, error)
	Close() error
	Addr() net.Addr
}

type EarlyListener interface {
	Accept(ctx context.Context) (*quic.Conn, error)
	Close() error
	Addr() net.Addr
}

// ValidateQUICOptions rejects the values ApplyQUICOptions cannot carry without
// narrowing them. The two packet sizes are int in QUICOptions and uint16 in
// quic-go: 65536 would wrap to zero (removing a ceiling or falling back to the
// library default), a negative value would be ignored, and anything in (0, 1200)
// would be silently raised by quic-go. Those are configuration errors, not
// values to clamp or ignore.
//
// Zero keeps its "unset / use the library default" meaning for the packet
// sizes, durations and stream limit. Everything accepted here is forwarded
// unchanged.
func ValidateQUICOptions(options QUICOptions) error {
	for _, field := range []struct {
		name  string
		value int
	}{
		{"initial_packet_size", options.InitialPacketSize},
		{"initial_packet_size_ceiling", options.InitialPacketSizeCeiling},
	} {
		if field.value == 0 {
			continue
		}
		if field.value < minimumInitialPacketSize {
			return E.New(field.name, " must be 0 (unset) or at least ",
				minimumInitialPacketSize, ", got ", field.value,
				"; a value below the QUIC minimum cannot be honoured and must not be clamped")
		}
		if field.value > maxUint16 {
			return E.New(field.name, " must not exceed ", maxUint16, ", got ", field.value,
				"; a larger value would wrap when narrowed to the QUIC packet size")
		}
	}
	if options.MaxConcurrentStreams < 0 {
		return E.New("max_concurrent_streams must not be negative, got ",
			options.MaxConcurrentStreams)
	}
	if options.IdleTimeout < 0 {
		return E.New("idle_timeout must not be negative, got ", options.IdleTimeout)
	}
	if options.KeepAlivePeriod < 0 {
		return E.New("keep_alive_period must not be negative, got ", options.KeepAlivePeriod)
	}
	return nil
}

// ApplyQUICOptions applies an option set to quicConfig. Invalid numeric bounds
// leave the config untouched instead of being narrowed or ignored field by
// field; call ValidateQUICOptions first to receive the error (the NewClient /
// NewService constructors do exactly that). The void return is kept for
// existing callers.
func ApplyQUICOptions(quicConfig *quic.Config, options QUICOptions) {
	if err := ValidateQUICOptions(options); err != nil {
		return
	}
	if options.StreamReceiveWindow != 0 {
		quicConfig.InitialStreamReceiveWindow = options.StreamReceiveWindow
		quicConfig.MaxStreamReceiveWindow = options.StreamReceiveWindow
	} else {
		if options.InitialStreamReceiveWindow != 0 {
			quicConfig.InitialStreamReceiveWindow = options.InitialStreamReceiveWindow
		}
		if options.MaxStreamReceiveWindow != 0 {
			quicConfig.MaxStreamReceiveWindow = options.MaxStreamReceiveWindow
		}
	}
	if options.ConnectionReceiveWindow != 0 {
		quicConfig.InitialConnectionReceiveWindow = options.ConnectionReceiveWindow
		quicConfig.MaxConnectionReceiveWindow = options.ConnectionReceiveWindow
	} else {
		if options.InitialConnectionReceiveWindow != 0 {
			quicConfig.InitialConnectionReceiveWindow = options.InitialConnectionReceiveWindow
		}
		if options.MaxConnectionReceiveWindow != 0 {
			quicConfig.MaxConnectionReceiveWindow = options.MaxConnectionReceiveWindow
		}
	}
	// A window whose ceiling sits below where it starts is not a smaller window, it is an
	// inconsistent one: the initial value is advertised to the peer, so it cannot be lowered to
	// the ceiling after the fact. Raising the ceiling to the initial value is the direction that
	// keeps what the caller promised and makes growth monotone, and it is the same normalisation
	// quic-go applies to its own pinned windows. Callers that get this wrong are visible here
	// instead of as a connection whose window can never grow.
	quicConfig.MaxStreamReceiveWindow = max(quicConfig.MaxStreamReceiveWindow, quicConfig.InitialStreamReceiveWindow)
	quicConfig.MaxConnectionReceiveWindow = max(quicConfig.MaxConnectionReceiveWindow, quicConfig.InitialConnectionReceiveWindow)
	if options.MaxConcurrentStreams > 0 {
		quicConfig.MaxIncomingStreams = int64(options.MaxConcurrentStreams)
	}
	if options.KeepAlivePeriod > 0 {
		quicConfig.KeepAlivePeriod = options.KeepAlivePeriod
	}
	if options.IdleTimeout > 0 {
		quicConfig.MaxIdleTimeout = options.IdleTimeout
	}
	if options.InitialPacketSize > 0 {
		quicConfig.InitialPacketSize = uint16(options.InitialPacketSize)
	}
	if options.InitialPacketSizeCeiling > 0 {
		quicConfig.InitialPacketSizeCeiling = uint16(options.InitialPacketSizeCeiling)
	}
	if options.DisablePathMTUDiscovery {
		quicConfig.DisablePathMTUDiscovery = true
	}
}

const (
	// minimumInitialPacketSize is QUIC's minimum Initial datagram size
	// (RFC 9000 section 14.1); quic-go raises a smaller explicit value, so it
	// cannot be honoured.
	minimumInitialPacketSize = 1200
	// maxUint16 is the largest value quic.Config.InitialPacketSize and
	// InitialPacketSizeCeiling can hold.
	maxUint16 = 1<<16 - 1
)

func SetDesiredBufferSizes(conn any) {
	socket, isSyscallConn := common.Cast[syscall.Conn](conn)
	if !isSyscallConn {
		return
	}
	rawConn, err := socket.SyscallConn()
	if err != nil {
		return
	}
	quic.SetDesiredBufferSizes(rawConn)
}

var _ quic.IOActivityConn = (*syscallConn)(nil)

type syscallConn struct {
	net.Conn
	socket  syscall.Conn
	onRead  func(size int)
	onWrite func(size int)
}

func (c *syscallConn) SyscallConn() (syscall.RawConn, error) {
	return c.socket.SyscallConn()
}

func (c *syscallConn) IOActivityFuncs() (onRead func(size int), onWrite func(size int)) {
	return c.onRead, c.onWrite
}

func (c *syscallConn) Upstream() any {
	return c.Conn
}

func (c *syscallConn) ReaderReplaceable() bool {
	return true
}

func (c *syscallConn) WriterReplaceable() bool {
	return true
}

func withSyscallConn(conn net.Conn) net.Conn {
	reader, readCounters := N.UnwrapCountReader(conn, nil)
	socket, isSyscallConn := reader.(syscall.Conn)
	if !isSyscallConn {
		SetDesiredBufferSizes(conn)
		return conn
	}
	_, writeCounters := N.UnwrapCountWriter(conn, nil)
	return &syscallConn{
		Conn:    conn,
		socket:  socket,
		onRead:  activityFunc(readCounters),
		onWrite: activityFunc(writeCounters),
	}
}

func activityFunc(counters []N.CountFunc) func(size int) {
	if len(counters) == 0 {
		return nil
	}
	return func(size int) {
		for _, counter := range counters {
			counter(int64(size))
		}
	}
}

func quicConfigWithHandshakeTimeout(quicConfig *quic.Config, handshakeTimeout time.Duration) *quic.Config {
	if handshakeTimeout <= 0 {
		return quicConfig
	}
	if quicConfig == nil {
		return &quic.Config{HandshakeIdleTimeout: handshakeTimeout}
	}
	if quicConfig.HandshakeIdleTimeout != 0 {
		return quicConfig
	}
	quicConfig.HandshakeIdleTimeout = handshakeTimeout
	return quicConfig
}

func Dial(ctx context.Context, conn net.Conn, config aTLS.Config, quicConfig *quic.Config) (*quic.Conn, error) {
	conn = withSyscallConn(conn)
	quicConfig = quicConfigWithHandshakeTimeout(quicConfig, config.HandshakeTimeout())
	if quicTLSConfig, isQUICConfig := config.(Config); isQUICConfig {
		quicConn, err := quicTLSConfig.Dial(ctx, conn, quicConfig)
		return quicConn, WrapError(err)
	}
	tlsConfig, err := config.STDConfig()
	if err != nil {
		return nil, err
	}
	quicConn, err := quic.DialConn(ctx, conn, tlsConfig, quicConfig)
	return quicConn, WrapError(err)
}

func DialEarly(ctx context.Context, conn net.Conn, config aTLS.Config, quicConfig *quic.Config) (*quic.Conn, error) {
	conn = withSyscallConn(conn)
	quicConfig = quicConfigWithHandshakeTimeout(quicConfig, config.HandshakeTimeout())
	if quicTLSConfig, isQUICConfig := config.(Config); isQUICConfig {
		quicConn, err := quicTLSConfig.DialEarly(ctx, conn, quicConfig)
		return quicConn, WrapError(err)
	}
	tlsConfig, err := config.STDConfig()
	if err != nil {
		return nil, err
	}
	quicConn, err := quic.DialEarlyConn(ctx, conn, tlsConfig, quicConfig)
	return quicConn, WrapError(err)
}

func CreateTransport(conn net.Conn, quicConnPtr **quic.Conn, config aTLS.Config, quicConfig *quic.Config) (http.RoundTripper, error) {
	conn = withSyscallConn(conn)
	handshakeTimeout := config.HandshakeTimeout()
	quicConfig = quicConfigWithHandshakeTimeout(quicConfig, handshakeTimeout)
	if quicTLSConfig, isQUICConfig := config.(Config); isQUICConfig {
		return quicTLSConfig.CreateTransport(conn, quicConnPtr, quicConfig), nil
	}
	tlsConfig, err := config.STDConfig()
	if err != nil {
		return nil, err
	}
	return &http3.Transport{
		TLSClientConfig: tlsConfig,
		QUICConfig:      quicConfig,
		Dial: func(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			cfg = quicConfigWithHandshakeTimeout(cfg, handshakeTimeout)
			quicConn, err := quic.DialEarlyConn(ctx, conn, tlsCfg, cfg)
			if err != nil {
				return nil, WrapError(err)
			}
			*quicConnPtr = quicConn
			return quicConn, nil
		},
	}, nil
}

func CreatePacketTransport(conn net.PacketConn, remoteAddr net.Addr, quicConnPtr **quic.Conn, config aTLS.Config, quicConfig *quic.Config) (http.RoundTripper, error) {
	if _, isSyscallConn := conn.(syscall.Conn); !isSyscallConn {
		SetDesiredBufferSizes(conn)
	}
	handshakeTimeout := config.HandshakeTimeout()
	quicConfig = quicConfigWithHandshakeTimeout(quicConfig, handshakeTimeout)
	if quicTLSConfig, isQUICConfig := config.(Config); isQUICConfig {
		return quicTLSConfig.CreatePacketTransport(conn, remoteAddr, quicConnPtr, quicConfig), nil
	}
	tlsConfig, err := config.STDConfig()
	if err != nil {
		return nil, err
	}
	return &http3.Transport{
		TLSClientConfig: tlsConfig,
		QUICConfig:      quicConfig,
		Dial: func(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			cfg = quicConfigWithHandshakeTimeout(cfg, handshakeTimeout)
			quicConn, err := quic.DialEarly(ctx, conn, remoteAddr, tlsCfg, cfg)
			if err != nil {
				return nil, WrapError(err)
			}
			*quicConnPtr = quicConn
			return quicConn, nil
		},
	}, nil
}

type ListenOptions struct {
	DisableVersionNegotiationPackets bool
	StatelessReset                   bool
	PacketCodec                      quic.PacketCodec
	PacketInterceptor                func(b []byte, addr net.Addr, info quic.PacketInfo) bool
}

func Listen(conn net.PacketConn, config aTLS.ServerConfig, quicConfig *quic.Config) (Listener, error) {
	return ListenWithOptions(conn, config, quicConfig, ListenOptions{})
}

func ListenWithOptions(conn net.PacketConn, config aTLS.ServerConfig, quicConfig *quic.Config, options ListenOptions) (Listener, error) {
	if _, isSyscallConn := conn.(syscall.Conn); !isSyscallConn {
		SetDesiredBufferSizes(conn)
	}
	quicConfig = quicConfigWithHandshakeTimeout(quicConfig, config.HandshakeTimeout())
	if quicTLSConfig, isQUICConfig := config.(ServerConfig); isQUICConfig {
		listener, err := quicTLSConfig.Listen(conn, quicConfig)
		return listener, WrapError(err)
	}
	tlsConfig, err := config.STDConfig()
	if err != nil {
		return nil, err
	}
	transport := quic.Transport{
		Conn:                             conn,
		DisableVersionNegotiationPackets: options.DisableVersionNegotiationPackets,
		PacketCodec:                      options.PacketCodec,
		PacketInterceptor:                options.PacketInterceptor,
	}
	transport.SetSingleUse(true)
	if options.StatelessReset {
		transport.StatelessResetKey = new(quic.StatelessResetKey)
		_, err = rand.Read(transport.StatelessResetKey[:])
		if err != nil {
			return nil, err
		}
	}
	listener, err := transport.Listen(tlsConfig, quicConfig)
	return listener, WrapError(err)
}

func ListenEarly(conn net.PacketConn, config aTLS.ServerConfig, quicConfig *quic.Config) (EarlyListener, error) {
	return ListenEarlyWithOptions(conn, config, quicConfig, ListenOptions{})
}

func ListenEarlyWithOptions(conn net.PacketConn, config aTLS.ServerConfig, quicConfig *quic.Config, options ListenOptions) (EarlyListener, error) {
	if _, isSyscallConn := conn.(syscall.Conn); !isSyscallConn {
		SetDesiredBufferSizes(conn)
	}
	quicConfig = quicConfigWithHandshakeTimeout(quicConfig, config.HandshakeTimeout())
	if quicTLSConfig, isQUICConfig := config.(ServerConfig); isQUICConfig {
		listener, err := quicTLSConfig.ListenEarly(conn, quicConfig)
		return listener, WrapError(err)
	}
	tlsConfig, err := config.STDConfig()
	if err != nil {
		return nil, err
	}
	transport := quic.Transport{
		Conn:                             conn,
		DisableVersionNegotiationPackets: options.DisableVersionNegotiationPackets,
		PacketCodec:                      options.PacketCodec,
		PacketInterceptor:                options.PacketInterceptor,
	}
	transport.SetSingleUse(true)
	if options.StatelessReset {
		transport.StatelessResetKey = new(quic.StatelessResetKey)
		_, err = rand.Read(transport.StatelessResetKey[:])
		if err != nil {
			return nil, err
		}
	}
	listener, err := transport.ListenEarly(tlsConfig, quicConfig)
	return listener, WrapError(err)
}

func ConfigureHTTP3(config aTLS.ServerConfig) error {
	if len(config.NextProtos()) == 0 {
		config.SetNextProtos([]string{http3.NextProtoH3})
	}
	if quicTLSConfig, isQUICConfig := config.(ServerConfig); isQUICConfig {
		quicTLSConfig.ConfigureHTTP3()
		return nil
	}
	tlsConfig, err := config.STDConfig()
	if err != nil {
		return err
	}
	http3.ConfigureTLSConfig(tlsConfig)
	return nil
}

type keepSessionKey struct{}

func ContextWithKeepSession(ctx context.Context) context.Context {
	return context.WithValue(ctx, (*keepSessionKey)(nil), true)
}

func KeepSessionFromContext(ctx context.Context) bool {
	keep, _ := ctx.Value((*keepSessionKey)(nil)).(bool)
	return keep
}

// CreationAdmission bounds one SHARED creation of a QUIC client connection.
//
// # Why a hook and why this shape
//
// The three clients (hysteria, hysteria2, TUIC) publish one connection and let concurrent demands
// share the creation that is already in flight. A caller that bounds this process's creation storm
// (resourceguard, a mobile network extension's budget) must be consulted exactly ONCE per creation,
// not once per waiting request, or a burst of N flows is charged N times for one socket. The
// creation is also the only place where the cost is: an established connection is reused without
// any new socket, handshake or authentication.
//
// The hook OWNS the call: it must invoke create exactly once and return its error. A hook that
// refuses must return its own error without calling create, and the shared offer fails as a whole -
// waiters see the refusal instead of a silently opened connection. A nil hook admits everything and
// is the previous behaviour.
//
// For TUIC this covers the authentication write too: `offerNew` performs it before returning, so
// the authentication stage cannot fail after the creation was already accounted as successful.
type CreationAdmission func(ctx context.Context, create func(context.Context) error) error
