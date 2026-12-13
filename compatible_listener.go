package tls

import (
	"errors"
	"net"
)

// A compatibleListener implements a network listener (net.Listener) for TLS connections.
type compatibleListener struct {
	net.Listener
	config *Config
}

// Accept waits for and returns the next incoming TLS connection.
// The returned connection is of type *Conn.
func (l *compatibleListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return Server(c, l.config).Compatible(), nil
}

// NewListenerCompatible creates a Listener which accepts connections from
// an inner Listener and wraps each connection with [Server].
// The configuration config must be non-nil and must include
// at least one certificate or else set GetCertificate.
func NewListenerCompatible(inner net.Listener, config *Config) net.Listener {
	l := new(compatibleListener)
	l.Listener = inner
	l.config = config
	return l
}

// ListenCompatible creates a TLS listener accepting connections on the
// given network address using net.Listen.
// The configuration config must be non-nil and must include
// at least one certificate or else set GetCertificate.
func ListenCompatible(network, laddr string, config *Config) (net.Listener, error) {
	// If this condition changes, consider updating http.Server.ServeTLS too.
	if config == nil || len(config.Certificates) == 0 &&
		config.GetCertificate == nil && config.GetConfigForClient == nil {
		return nil, errors.New("tls: neither Certificates, GetCertificate, nor GetConfigForClient set in Config")
	}
	l, err := net.Listen(network, laddr)
	if err != nil {
		return nil, err
	}
	return NewListenerCompatible(l, config), nil
}

// A fullCompatibleListener implements a network listener (net.Listener) for TLS connections.
type fullCompatibleListener struct {
	net.Listener
	config *Config
}

// Accept waits for and returns the next incoming TLS connection.
// The returned connection is of type *Conn.
func (l *fullCompatibleListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return Server(c, l.config).FullCompatible(), nil
}

// NewListenerFullCompatible creates a Listener which accepts connections from
// an inner Listener and wraps each connection with [Server].
// The configuration config must be non-nil and must include
// at least one certificate or else set GetCertificate.
func NewListenerFullCompatible(inner net.Listener, config *Config) net.Listener {
	l := new(fullCompatibleListener)
	l.Listener = inner
	l.config = config
	return l
}

// ListenFullCompatible creates a TLS listener accepting connections on the
// given network address using net.Listen.
// The configuration config must be non-nil and must include
// at least one certificate or else set GetCertificate.
func ListenFullCompatible(network, laddr string, config *Config) (net.Listener, error) {
	// If this condition changes, consider updating http.Server.ServeTLS too.
	if config == nil || len(config.Certificates) == 0 &&
		config.GetCertificate == nil && config.GetConfigForClient == nil {
		return nil, errors.New("tls: neither Certificates, GetCertificate, nor GetConfigForClient set in Config")
	}
	l, err := net.Listen(network, laddr)
	if err != nil {
		return nil, err
	}
	return NewListenerFullCompatible(l, config), nil
}
