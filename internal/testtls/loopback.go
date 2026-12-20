package testtls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"time"

	aTLS "github.com/sagernet/sing/common/tls"
)

// LoopbackConfig adapts a standard TLS config to sing's config interfaces for
// real loopback handshakes. The production code always takes its STDConfig path
// here; Client/Server exist only to satisfy the interfaces.
type LoopbackConfig struct {
	std              *tls.Config
	nextProtos       []string
	handshakeTimeout time.Duration
}

func NewLoopbackConfig(config *tls.Config) *LoopbackConfig {
	return &LoopbackConfig{std: config}
}

// Standard exposes the underlying standard-library config for test settings
// such as ClientSessionCache that sing's config interface does not model.
func (c *LoopbackConfig) Standard() *tls.Config { return c.std }

func NewLoopbackTLSPair() (server *LoopbackConfig, client *LoopbackConfig, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	certificate := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	server = NewLoopbackConfig(&tls.Config{Certificates: []tls.Certificate{certificate}})
	client = NewLoopbackConfig(&tls.Config{InsecureSkipVerify: true, ServerName: "localhost"})
	return server, client, nil
}

func (c *LoopbackConfig) ServerName() string { return c.std.ServerName }
func (c *LoopbackConfig) SetServerName(name string) {
	c.std.ServerName = name
}
func (c *LoopbackConfig) NextProtos() []string {
	if len(c.nextProtos) > 0 {
		return append([]string(nil), c.nextProtos...)
	}
	return append([]string(nil), c.std.NextProtos...)
}
func (c *LoopbackConfig) SetNextProtos(nextProtos []string) {
	c.nextProtos = append([]string(nil), nextProtos...)
}
func (c *LoopbackConfig) HandshakeTimeout() time.Duration { return c.handshakeTimeout }
func (c *LoopbackConfig) SetHandshakeTimeout(timeout time.Duration) {
	c.handshakeTimeout = timeout
}
func (c *LoopbackConfig) STDConfig() (*tls.Config, error) {
	config := c.std.Clone()
	if len(c.nextProtos) > 0 {
		config.NextProtos = append([]string(nil), c.nextProtos...)
	}
	return config, nil
}
func (c *LoopbackConfig) Client(conn net.Conn) (aTLS.Conn, error) {
	config, err := c.STDConfig()
	if err != nil {
		return nil, err
	}
	return tls.Client(conn, config), nil
}
func (c *LoopbackConfig) Clone() aTLS.Config {
	return &LoopbackConfig{
		std:              c.std.Clone(),
		nextProtos:       append([]string(nil), c.nextProtos...),
		handshakeTimeout: c.handshakeTimeout,
	}
}
func (c *LoopbackConfig) Start() error { return nil }
func (c *LoopbackConfig) Close() error { return nil }
func (c *LoopbackConfig) Server(conn net.Conn) (aTLS.Conn, error) {
	config, err := c.STDConfig()
	if err != nil {
		return nil, err
	}
	return tls.Server(conn, config), nil
}

var (
	_ aTLS.Config       = (*LoopbackConfig)(nil)
	_ aTLS.ServerConfig = (*LoopbackConfig)(nil)
)
