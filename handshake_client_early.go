// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"context"

	"gitlab.com/go-extension/tls/internal/tls13"
)

const baseCachedData = 6 //  ChangeCipherSpec

type clientHandshakeStateEarly struct {
	hello        *clientHelloMsg
	cachedHello  []byte
	keyShareKeys []*keySharePrivateKeys

	session     *SessionState
	earlySecret *tls13.EarlySecret
	binderKey   []byte

	echContext *echClientContext
}

func (c *Conn) clientEarlyHandshake(ctx context.Context) (err error) {
	hs := c.earlyHandshakeState.clientState
	cachedData := c.sendBuf
	sendEarlyData := true

	c.vers = 0
	c.out.version = 0
	c.clientProtocol = ""
	c.serverProtocolSetting = nil
	c.clientProtocolSetting = nil
	c.earlyHandshakeState.clientState = nil
	if len(cachedData) <= baseCachedData {
		cachedData = nil
		sendEarlyData = false
	}

	c.sendBuf = hs.cachedHello
	if _, err := c.flush(); err != nil {
		return err
	}
	hs.cachedHello = nil

	c.sendBuf = cachedData
	if _, err := c.flush(); err != nil {
		return err
	}
	cachedData = nil

	err = c.doClientHandshake(ctx, hs.hello, hs.keyShareKeys, hs.echContext, hs.session, hs.earlySecret, hs.binderKey, sendEarlyData)
	if err != nil {
		goto handshake_failed
	}

	return nil

handshake_failed:
	if cacheKey := c.clientSessionCacheKey(); cacheKey != "" {
		c.config.ClientSessionCache.Put(cacheKey, nil)
	}

	return err
}
