// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import "bytes"

// ConfirmHandshake waits for the handshake to reach a point at which
// the connection is certainly not replayed. That is, after receiving
// the Client Finished.
//
// If ConfirmHandshake returns an error and until ConfirmHandshake
// returns, the 0-RTT data should not be trusted not to be replayed.
//
// This is only meaningful in TLS 1.3 when Allow0RTT is true and the
// client sent valid 0-RTT data. In any other case it's equivalent to
// calling Handshake.
func (c *Conn) ConfirmHandshake() error {
	var err error
	if err = c.Handshake(); err != nil {
		return err
	}

	if c.isHandshakeComplete.Load() {
		return nil
	}

	c.in.Lock()
	defer c.in.Unlock()

	if c.isHandshakeComplete.Load() {
		return nil
	}

	input := bytes.NewBuffer(make([]byte, 0, min(c.earlyHandshakeState.remaining, maxPlaintext)))
	for {
		if c.input.Len() > 0 {
			c.input.WriteTo(input)
		}

		if err != nil {
			goto done
		}

		for c.hand.Len() > 0 {
			if err = c.handlePostHandshakeMessage(); err != nil {
				goto done
			}
		}

		if c.isHandshakeComplete.Load() {
			goto done
		}

		err = c.readRecord()
	}

done:
	c.input.Reset(input.Bytes())
	return err
}

func (c *Conn) readingEarlyData() bool {
	return c.earlyHandshakeState.serverState != nil
}

func (c *Conn) discardingEarlyData() bool {
	return c.earlyHandshakeState.discarding
}

func (c *Conn) acceptEarlyData(hs *serverHandshakeStateTLS13) {
	c.earlyHandshakeState.remaining = hs.sessionState.maxEarlyData
	c.earlyHandshakeState.serverState = hs
	c.earlyHandshakeState.accepted = true
	c.earlyHandshakeState.isWritable.Store(true)
}

func (c *Conn) discardEarlyData() error {
	c.earlyHandshakeState.discarding = true
	for c.hand.Len() == 0 {
		if err := c.readRecord(); err != nil {
			return err
		}
	}
	c.earlyHandshakeState.discarding = false

	return nil
}

func (c *Conn) doEarlyHandshake() error {
	c.handshakeMutex.Lock()
	defer c.handshakeMutex.Unlock()

	hs := c.earlyHandshakeState.serverState
	c.earlyHandshakeState.serverState = nil

	c.handshakeErr = hs.doEarlyHandshake()
	return c.handshakeErr
}
