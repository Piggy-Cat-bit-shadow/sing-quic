// Package testtls provides the minimal TLS configuration doubles the sing-quic
// constructor tests need. The tests exercise option validation and the config
// they produce at construction time; no TLS handshake is performed.
package testtls

import (
	"crypto/tls"
	"errors"
	"net"
	"time"

	aTLS "github.com/sagernet/sing/common/tls"
)

// Config implements both aTLS.Config and aTLS.ServerConfig.
type Config struct {
	NextProtoList []string
}

func (*Config) ServerName() string     { return "" }
func (*Config) SetServerName(string)   {}
func (c *Config) NextProtos() []string { return c.NextProtoList }
func (c *Config) SetNextProtos(nextProto []string) {
	c.NextProtoList = append([]string(nil), nextProto...)
}
func (*Config) HandshakeTimeout() time.Duration   { return 0 }
func (*Config) SetHandshakeTimeout(time.Duration) {}
func (c *Config) STDConfig() (*tls.Config, error) {
	return &tls.Config{NextProtos: c.NextProtoList}, nil
}
func (*Config) Client(net.Conn) (aTLS.Conn, error) { return nil, errors.New("testtls: no handshake") }
func (c *Config) Clone() aTLS.Config               { clone := *c; return &clone }
func (*Config) Start() error                       { return nil }
func (*Config) Close() error                       { return nil }
func (*Config) Server(net.Conn) (aTLS.Conn, error) { return nil, errors.New("testtls: no handshake") }

var (
	_ aTLS.Config       = (*Config)(nil)
	_ aTLS.ServerConfig = (*Config)(nil)
)
