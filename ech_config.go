// Copyright 2025 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"cmp"
	"crypto/hpke"
	"fmt"
	"io"
	"reflect"
	"slices"

	"gitlab.com/CoiaPrant/lib/sys"
	"gitlab.com/go-extension/tls/extensions"
	"gitlab.com/go-extension/tls/internal/byteorder"
)

// ECHConfig configures Encrypted Client Hello (ECH).
type ECHConfig struct {
	// Disabled disables ECH, including GREASE ECH.
	Disabled bool

	// Dummy configures GREASE ECH, which is offered when no real ECH config
	// is available.
	//
	// If nil, the default Go behavior is used.
	//
	// If non-nil, GREASE ECH is offered according to this configuration.
	Dummy *ECHDummyConfig

	// Preferences specifies the preferred HPKE AEADs for ECH cipher suite
	// selection.
	//
	// When multiple compatible cipher suites are available, AEADs are
	// preferred in the order listed here. Any remaining compatible cipher
	// suites are then considered in their configured order.
	//
	// If Preferences is nil, a hardware-aware default preference is used
	// (AES-GCM on systems with AES hardware acceleration, otherwise
	// ChaCha20-Poly1305). If Preferences is empty, no AEAD preference is
	// applied and compatible cipher suites are selected in their configured
	// order; the first compatible cipher suite is picked.
	Preferences []hpke.AEAD

	// KeepCipherSuites controls whether to keep non-TLS 1.3 cipher suites in
	// ClientHelloInner.
	//
	// If false, non-TLS 1.3 cipher suites are removed from ClientHelloInner.
	// TLS 1.3 cipher suites and GREASE values are always kept.
	KeepCipherSuites bool

	// InnerExtensions is the list of extensions sent in ClientHelloInner.
	//
	// If nil, the default set of inner extensions is used.
	InnerExtensions []Extension

	// OuterExtensions is the list of extensions sent in ClientHelloOuter.
	//
	// If nil, the default set of outer extensions is used.
	OuterExtensions []Extension

	// CompressedExtensions is the list of extension types whose payloads
	// are not duplicated in ClientHelloInner.
	//
	// A compressed extension's full content is carried in ClientHelloOuter,
	// and ClientHelloInner references it via the ech_outer_extensions
	// extension.
	//
	// Each extension in this list is matched against OuterExtensions by type
	// (not by ID, since GREASE IDs are randomized). Extensions not present
	// in OuterExtensions are not compressed.
	//
	// EncryptedClientHello, ECHOuter, and PreSharedKey must not appear in
	// this list, as required by RFC 9849. Padding must not appear in this
	// list either, as an additional restriction of this implementation.
	//
	// If nil, the default set of compressed extensions is used.
	CompressedExtensions []Extension
}

func (c *ECHConfig) preferences() []uint16 {
	if c.Preferences != nil {
		preference := make([]uint16, 0, len(c.Preferences))
		for _, aead := range c.Preferences {
			preference = append(preference, aead.ID())
		}
		return preference
	}
	if sys.HasAESGCMHardwareSupport() {
		return []uint16{hpke.AES128GCM().ID(), hpke.AES256GCM().ID()}
	}
	return []uint16{hpke.ChaCha20Poly1305().ID()}
}

func (config *ECHConfig) Clone() *ECHConfig {
	if config == nil {
		return nil
	}

	return &ECHConfig{
		Disabled:             config.Disabled,
		Dummy:                config.Dummy.Clone(),
		Preferences:          slices.Clone(config.Preferences),
		KeepCipherSuites:     config.KeepCipherSuites,
		InnerExtensions:      slices.Clone(config.InnerExtensions),
		OuterExtensions:      slices.Clone(config.OuterExtensions),
		CompressedExtensions: slices.Clone(config.CompressedExtensions),
	}
}

func (c *Config) echInnerExtensions() []Extension {
	echConfig := c.echConfig()
	switch {
	case echConfig.InnerExtensions != nil:
		return cloneExtensions(echConfig.InnerExtensions)
	case c.Defaults.AllSupportedExtensions:
		return fullInnerExtensions()
	default:
		return defaultInnerExtensions()
	}
}

func (c *Config) echOuterExtensions() []Extension {
	echConfig := c.echConfig()
	switch {
	case echConfig.OuterExtensions != nil:
		return cloneExtensions(echConfig.OuterExtensions)
	case c.Defaults.AllSupportedExtensions:
		return fullOuterExtensions()
	default:
		return defaultOuterExtensions()
	}
}

func (c *Config) echCompressedExtensions() []Extension {
	echConfig := c.echConfig()
	switch {
	case echConfig.CompressedExtensions != nil:
		return cloneExtensions(echConfig.CompressedExtensions)
	case c.Defaults.AllSupportedExtensions:
		return fullCompressedExtensions()
	default:
		return defaultCompressedExtensions()
	}
}

func setupECH(inner *clientHelloMsg, c *ECHConfig) {
	inner.encryptedClientHello = []byte{byte(innerECHExt)} // indicate inner hello

	// We need to explicitly set these 1.2 fields to nil, as we do not
	// marshal them when encoding the inner hello, otherwise transcripts
	// will later mismatch.
	inner.supportedPoints = nil
	inner.ticketSupported = false
	inner.secureRenegotiationSupported = false
	inner.encryptThenMAC = false
	inner.extendedMasterSecret = false
	if !c.KeepCipherSuites {
		inner.cipherSuites = slices.DeleteFunc(inner.cipherSuites, func(suite uint16) bool {
			if isGREASE(suite) {
				return false
			}
			return cipherSuiteTLS13ByID(suite) == nil
		})
	}
	inner.supportedVersions = slices.DeleteFunc(inner.supportedVersions, func(v uint16) bool {
		if isGREASE(v) {
			return false
		}
		return v < VersionTLS13
	})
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

func (c *Config) setupClientHelloExtensions(outer, inner *clientHelloMsg) error {
	// If we already setup, update ECHOuterExtension value only.
	if inner.echCompressedExts != nil {
		inner.echOuterExts = outer.echOuterExtensions(inner.echCompressedExts)
		return nil
	}

	// Align the extensions in the inner ClientHello with the outer ClientHello if needed.
	c.alignClientHelloExtensions(inner, outer)

	// Setup the ECHOuterExtension.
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

func (c *Config) setupECH(outer, inner *clientHelloMsg) error {
	if !inner.isInnerHello() {
		return c.setupDummyECH(outer)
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

	return c.setupClientHelloExtensions(outer, inner)
}
