// Copyright 2025 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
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

func (config *ECHConfig) innerExtensions() []Extension {
	if config.InnerExtensions != nil {
		return config.InnerExtensions
	}

	return defaultInnerExtensions
}

func (config *ECHConfig) outerExtensions() []Extension {
	if config.OuterExtensions != nil {
		return config.OuterExtensions
	}

	return defaultOuterExtensions
}

func (config *ECHConfig) compressedExtensions() []Extension {
	if config.CompressedExtensions != nil {
		return config.CompressedExtensions
	}

	return defaultCompressedExtensions
}

func generateOuterPSK(rand io.Reader, outer, inner *clientHelloMsg) error {
	hasOuterPSK := func(ext Extension) bool {
		_, ok := ext.(*extensions.PreSharedKey)
		return ok
	}
	if inner.pskIdentities == nil || inner.pskBinders == nil || !slices.ContainsFunc(outer.exts, hasOuterPSK) {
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

func (config *Config) setupInnerClientHelloCompress(outer, inner *clientHelloMsg) error {
	if !inner.echInner() {
		return nil
	}

	// Any extensions which have changed in hello, but are mirrored in the
	// outer hello and compressed, need to be copied to the outer hello, so
	// they can be properly decompressed by the server
	outer.keyShares = inner.keyShares // HRR
	outer.pskModes = inner.pskModes
	outer.earlyData = inner.earlyData
	if err := generateOuterPSK(config.rand(), outer, inner); err != nil {
		return err
	}

	if inner.echCompressedExts != nil {
		inner.echOuterExts = outer.echOuterExtensions(inner.echCompressedExts)
		return nil
	}

	compressed := slices.Clone(config.echConfig().compressedExtensions())

	exts := make([]Extension, 0, len(inner.exts)+len(compressed))
	echCompressedExts := make([]Extension, 0, len(compressed))
	for _, extension := range inner.exts {
		exts = append(exts, extension)

		if _, ok := extension.(*extensions.ECHOuter); !ok {
			continue
		}

		for _, ext := range outer.exts {
			if ext == nil {
				continue
			}

			for i, extension := range compressed {
				switch extension.(type) {
				case nil,
					*extensions.EncryptedClientHello,
					*extensions.ECHOuter,
					*extensions.Padding:
					continue
				}

				if reflect.TypeOf(ext) != reflect.TypeOf(extension) {
					continue
				}

				exts = append(exts, ext)
				echCompressedExts = append(echCompressedExts, ext)
				compressed = slices.Delete(compressed, i, i+1)
				break
			}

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
