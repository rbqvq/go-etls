// Copyright 2025 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"fmt"
	"sync/atomic"
)

type EarlyDataExceededError struct {
	Maximum   uint32
	Remaining uint32
}

func (e *EarlyDataExceededError) Error() string {
	return fmt.Sprintf("tls: early data exceeds maximum allowed size of %d bytes", e.Maximum)
}

type earlyHandshakeState struct {
	remaining uint32
	accepted  bool

	// For client only
	unattached  bool
	clientState *clientHandshakeStateEarly

	// For server only
	isWritable  atomic.Bool
	discarding  bool
	serverState *serverHandshakeStateTLS13
}

func (c *Conn) allowEarlyData() bool {
	return c.quic != nil || c.config.allowEarlyData()
}

func (c *Conn) attachRequired() bool {
	return c.earlyHandshakeState.unattached
}

func (c *Conn) isWritable() bool {
	return c.isHandshakeComplete.Load() || c.earlyHandshakeState.isWritable.Load()
}

func (c *Conn) checkEarlyData(n int) bool {
	delta := uint32(n)
	if c.earlyHandshakeState.remaining < delta {
		return false
	}

	c.earlyHandshakeState.remaining -= delta
	return true
}

func (c *Conn) throwEarlyDataExceeded() error {
	var session *SessionState
	switch c.isClient {
	case true:
		session = c.earlyHandshakeState.clientState.session
	default:
		session = c.earlyHandshakeState.serverState.sessionState
	}

	return &EarlyDataExceededError{
		Maximum:   session.maxEarlyData,
		Remaining: c.earlyHandshakeState.remaining,
	}
}
