// Copyright 2023 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"slices"

	"gitlab.com/go-extension/rand"
	"gitlab.com/go-extension/tls/extensions"
)

type extensionState struct {
	storage map[any]any
}

func (s *extensionState) Get(key any) (any, bool) {
	if s.storage == nil {
		return nil, false
	}

	v, ok := s.storage[key]
	return v, ok
}

func (s *extensionState) Set(key, value any) {
	if s.storage == nil {
		s.storage = make(map[any]any)
	}
	s.storage[key] = value
}

type extensionConn struct {
	conn       *Conn
	minVersion uint16
	maxVersion uint16
	*extensionState
}

func (c *extensionConn) ConnectionState() extensions.ConnectionState {
	var state extensions.ConnectionState
	state.MinVersion = c.minVersion
	state.MaxVersion = c.maxVersion
	state.Version = c.conn.vers
	state.DidResume = c.conn.didResume
	state.CipherSuite = c.conn.cipherSuite
	state.SelectedGroup = uint16(c.conn.curveID)
	state.NegotiatedProtocol = c.conn.clientProtocol
	state.ClientProtocolSetting = c.conn.clientProtocolSetting
	state.ServerProtocolSetting = c.conn.serverProtocolSetting
	state.ServerName = c.conn.serverName
	state.VerifiedDC = c.conn.verifiedDC != nil
	state.ECHAccepted = c.conn.echAccepted
	state.EarlyDataAccepted = c.conn.earlyDataAccepted()
	state.HelloRetryRequest = c.conn.didHRR
	return state
}

type Extension = extensions.Extension

type ExtensionState interface {
	Get(key any) (any, bool)
}

func isExtension[T Extension](extension Extension) bool {
	_, ok := extension.(T)
	return ok
}

func hasExtension[T Extension](extensions []Extension) bool {
	return slices.ContainsFunc(extensions, isExtension[T])
}

func shuffleExtensions(exts []Extension) {
	rand.Crypto.Shuffle(len(exts), func(i, j int) {
		exts[i], exts[j] = exts[j], exts[i]
	})
}

func (c *Conn) initialExtensions(exts []Extension, minVersion, maxVersion uint16) {
	conn := &extensionConn{
		conn:           c,
		minVersion:     minVersion,
		maxVersion:     maxVersion,
		extensionState: c.extensionState,
	}
	for i := range exts {
		exts[i].Initialize(conn)
	}
}

func (c *Conn) dispatchExtensions(messageType uint8, exts, from []Extension) error {
	for i := range from {
		extension, ok := from[i].(*extensions.Unknown)
		if !ok {
			continue
		}

		for j := range exts {
			if extension.ID() != exts[j].ID() {
				continue
			}

			ok, err := exts[j].Unmarshal(messageType, extension.Data)
			if !ok {
				return c.sendAlert(alertDecodeError)
			}
			if err != nil {
				c.sendAlert(alertIllegalParameter)
				return err
			}
			break
		}
	}
	return nil
}

func cloneExtensions(exts []Extension) []Extension {
	exts = slices.Clone(exts)
	j := 0
	for i := range exts {
		if exts[i] == nil {
			continue
		}

		exts[j] = exts[i].Clone()
		j++
	}
	return exts[:j]
}
