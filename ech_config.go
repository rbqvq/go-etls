// Copyright 2025 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"cmp"
	"fmt"
	"io"
	"reflect"
	"slices"

	"gitlab.com/go-extension/tls/extensions"
	"gitlab.com/go-extension/tls/internal/byteorder"
)

type ECHConfig struct {
	// If disabled is true, ECH will be disabled.
	Disabled bool

	// Dummy are the parameters used by the client when it
	// offers the dummy ECH extension.
	Dummy *ECHDummyConfig

	// KeepCipherSuites controls whether to keep non-TLS 1.3 cipher suites
	// in ClientHelloInner.
	KeepCipherSuites bool

	// InnerExtensions defines extensions to ClientHelloInner.
	InnerExtensions []Extension

	// OuterExtensions defines extensions to ClientHelloOuter.
	OuterExtensions []Extension

	// CompressedExtensions defines extensions for extract from outer.
	CompressedExtensions []Extension
}

func (config *ECHConfig) Clone() *ECHConfig {
	if config == nil {
		return nil
	}

	return &ECHConfig{
		Disabled:             config.Disabled,
		Dummy:                config.Dummy.Clone(),
		KeepCipherSuites:     config.KeepCipherSuites,
		InnerExtensions:      slices.Clone(config.InnerExtensions),
		OuterExtensions:      slices.Clone(config.OuterExtensions),
		CompressedExtensions: slices.Clone(config.CompressedExtensions),
	}
}

func (c *Config) echInnerExtensions() []Extension {
	config := c.clientECHConfig()
	switch {
	case config.InnerExtensions != nil:
		return cloneExtensions(config.InnerExtensions)
	case c.Defaults.AllSupportedExtensions:
		return fullInnerExtensions()
	default:
		return defaultInnerExtensions()
	}
}

func (c *Config) echOuterExtensions() []Extension {
	config := c.clientECHConfig()
	switch {
	case config.OuterExtensions != nil:
		return cloneExtensions(config.OuterExtensions)
	case c.Defaults.AllSupportedExtensions:
		return fullOuterExtensions()
	default:
		return defaultOuterExtensions()
	}
}

func (c *Config) echCompressedExtensions() []Extension {
	config := c.clientECHConfig()
	switch {
	case config.CompressedExtensions != nil:
		return cloneExtensions(config.CompressedExtensions)
	case c.Defaults.AllSupportedExtensions:
		return fullCompressedExtensions()
	default:
		return defaultCompressedExtensions()
	}
}

func generateOuterPSK(rand io.Reader, outer, inner *clientHelloMsg) error {
	if inner.pskIdentities == nil || inner.pskBinders == nil || !hasExtension[*extensions.PreSharedKey](outer.exts) {
		outer.pskIdentities = nil
		outer.pskBinders = nil
		return nil
	}

	outer.pskIdentities = make([]pskIdentity, len(inner.pskIdentities))
	for i := range outer.pskIdentities {
		outer.pskIdentities[i].label = make([]byte, len(inner.pskIdentities[i].label))
		if _, err := io.ReadFull(rand, outer.pskIdentities[i].label); err != nil {
			return err
		}

		var obfuscatedTicketAge [4]byte
		if _, err := rand.Read(obfuscatedTicketAge[:]); err != nil {
			return err
		}
		outer.pskIdentities[i].obfuscatedTicketAge = byteorder.BEUint32(obfuscatedTicketAge[:])
	}

	outer.pskBinders = make([][]byte, len(inner.pskBinders))
	for i := range outer.pskBinders {
		outer.pskBinders[i] = make([]byte, len(inner.pskBinders[i]))
		if _, err := io.ReadFull(rand, outer.pskBinders[i]); err != nil {
			return err
		}
	}

	return nil
}

func (c *Config) alignClientHelloExtensions(inner, outer *clientHelloMsg) {
	if !c.ShuffleExtensions {
		return
	}

	// Ensure that extensions present in both ClientHellos keep the same
	// relative ordering as in the outer ClientHello. Extensions that only
	// exist in the inner ClientHello retain their original relative order.
	order := make(map[uint16]int, len(outer.exts))
	for j := range outer.exts {
		id := outer.exts[j].ID()
		order[id] = j
	}
	slices.SortStableFunc(inner.exts, func(a, b Extension) int {
		x, ok := order[a.ID()]
		if !ok {
			return 0
		}
		y, ok := order[b.ID()]
		if !ok {
			return 0
		}
		return cmp.Compare(x, y)
	})
}

func (c *Config) setupInnerClientHello(outer, inner *clientHelloMsg) error {
	if !inner.isInnerHello() {
		return nil
	}

	// Any extensions which have changed in hello, but are mirrored in the
	// outer hello and compressed, need to be copied to the outer hello, so
	// they can be properly decompressed by the server
	outer.cookie = inner.cookie       // HelloRetryRequest
	outer.keyShares = inner.keyShares // HelloRetryRequest
	outer.pskModes = inner.pskModes
	outer.earlyData = inner.earlyData
	if err := generateOuterPSK(c.rand(), outer, inner); err != nil {
		return err
	}

	// If we already setup, update the ECHOuterExtension only.
	if inner.echCompressedExts != nil {
		inner.echOuterExts = outer.echOuterExtensions(inner.echCompressedExts)
		return nil
	}

	// Align the extensions in the inner ClientHello with the outer ClientHello if needed.
	c.alignClientHelloExtensions(inner, outer)

	compressed := c.echCompressedExtensions()
	exts := make([]Extension, 0, len(inner.exts)+len(compressed))
	echCompressedExts := make([]Extension, 0, len(compressed))
	for i := range inner.exts {
		exts = append(exts, inner.exts[i])

		if !isExtension[*extensions.ECHOuter](inner.exts[i]) {
			continue
		}

		for j := range outer.exts {
			for i := range compressed {
				switch compressed[i].(type) {
				case *extensions.EncryptedClientHello,
					*extensions.ECHOuter,
					*extensions.Padding,
					*extensions.PreSharedKey:
					// RFC 9849
					return fmt.Errorf("tls: invalid compressed extension %T", compressed[i])
				}

				// We fill GREASE extension ID in Outer ClientHello. So we must use reflect.TypeOf to
				// compare the types of the extensions instead of comparing their IDs.
				if reflect.TypeOf(outer.exts[j]) != reflect.TypeOf(compressed[i]) {
					continue
				}

				exts = append(exts, outer.exts[j])
				echCompressedExts = append(echCompressedExts, outer.exts[j])
				compressed = slices.Delete(compressed, i, i+1)
				break
			}

			// If there are no more extensions to compress, break out of the loop
			if len(compressed) <= 0 {
				break
			}
		}
	}

	inner.exts = exts
	inner.echCompressedExts = echCompressedExts
	inner.echOuterExts = outer.echOuterExtensions(echCompressedExts)
	return nil
}
