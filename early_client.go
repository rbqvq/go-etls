// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"errors"
	"io"
	"net"
)

// EarlyClient creates a new *Conn configured for early data usage as a client.
// The provided config must have early data enabled and support TLS 1.3 or later.
// The returned *Conn is not yet attached to a net.Conn; the Attach method must be called before io operations.
func EarlyClient(config *Config) (*Conn, error) {
	if config == nil {
		config = defaultConfig()
	}

	if !config.allowEarlyData() {
		return nil, errors.New("tls: early_data not allowed in the config")
	}

	if config.maxSupportedVersion(true, false) < VersionTLS13 {
		return nil, errors.New("tls: early_data requires TLS 1.3 or later")
	}

	c := &Conn{
		config:         config,
		extensionState: new(extensionState),
		isClient:       true,
	}
	c.handshakeFn = c.clientEarlyHandshake

	hello, keyShareKeys, ech, err := c.makeClientHello()
	if err != nil {
		return nil, err
	}

	session, earlySecret, binderKey, err := c.loadSession(hello, ech, c.allowEarlyData())
	if err != nil {
		return nil, err
	}

	if !hello.earlyData {
		return nil, errors.New("tls: early_data unavailable currently")
	}

	err = c.setupClientHello(hello, ech)
	if err != nil {
		return nil, err
	}

	c.buffering = true
	if _, err := c.writeHandshakeRecord(hello, nil); err != nil {
		return nil, err
	}
	cachedHello := c.sendBuf

	c.vers = VersionTLS13
	c.out.version = VersionTLS13
	c.sendBuf = make([]byte, 0, baseCachedData+min(session.maxEarlyData, maxCiphertextTLS13))
	if err := c.writeChangeCipherRecord(); err != nil {
		return nil, err
	}

	if err := c.setupEarlySecret(hello, ech, session, earlySecret); err != nil {
		return nil, err
	}

	c.offerEarlyData(&clientHandshakeStateEarly{
		hello:        hello,
		cachedHello:  cachedHello,
		keyShareKeys: keyShareKeys,
		session:      session,
		earlySecret:  earlySecret,
		binderKey:    binderKey,
		echContext:   ech,
	})
	c.clientProtocol = session.alpnProtocol
	c.serverProtocolSetting = session.alpnServerSetting
	c.clientProtocolSetting = session.alpnClientSetting
	return c, nil
}

// Attach attaches a net.Conn to the *Conn.
// It is used for early data connections, where the handshake is performed before the connection is attached.
func (c *Conn) Attach(conn net.Conn) error {
	if !c.attachRequired() {
		return errors.ErrUnsupported
	}
	c.earlyHandshakeState.unattached = false

	if fn := c.config.behavior().Transport; fn != nil {
		fn(conn, ConnectionState{})
	}

	c.conn = conn
	return nil
}

func (c *Conn) WriteEarlyData(b []byte) (int, error) {
	c.handshakeMutex.Lock()
	defer c.handshakeMutex.Unlock()

	if !c.earlyDataOffered() {
		return 0, errors.ErrUnsupported
	}

	c.out.Lock()
	defer c.out.Unlock()

	if !c.checkEarlyData(len(b)) {
		return 0, c.throwEarlyDataExceeded()
	}

	return c.writeRecordLocked(recordTypeApplicationData, b)
}

type earlyWriter struct {
	c *Conn
}

func (w *earlyWriter) Write(b []byte) (int, error) {
	return w.c.WriteEarlyData(b)
}

func (c *Conn) EarlyWriter() io.Writer {
	return &earlyWriter{c: c}
}

func (c *Conn) earlyDataOffered() bool {
	return c.earlyHandshakeState.clientState != nil
}

func (c *Conn) earlyDataAccepted() bool {
	return c.earlyHandshakeState.accepted
}

func (c *Conn) offerEarlyData(hs *clientHandshakeStateEarly) {
	c.earlyHandshakeState.remaining = hs.session.maxEarlyData
	c.earlyHandshakeState.unattached = true
	c.earlyHandshakeState.clientState = hs
}

func (c *Conn) acceptedEarlyData() {
	c.earlyHandshakeState.accepted = true
}

func (c *Conn) rejectedEarlyData() {
	if c.quic == nil {
		return
	}

	c.quicRejectedEarlyData()
}
