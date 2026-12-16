// Copyright 2023 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"crypto/ecdh"
	"crypto/hpke"
	"fmt"
	"io"
	"slices"

	"gitlab.com/go-extension/rand"
)

type ECHCipher struct {
	KEM  hpke.KEM
	KDF  hpke.KDF
	AEAD hpke.AEAD
}

// ECHDummyConfig is a GREASE ECH configuration.
type ECHDummyConfig struct {
	// Disabled disables GREASE ECH.
	Disabled bool

	// ConfigIds is the candidate list of ECH config IDs to pick from.
	//
	// If empty, a random ID in [0, 255] is used.
	ConfigIds []uint8

	// CipherSuites is the candidate list of HPKE cipher suites to pick from.
	//
	// If empty, default value is used.
	CipherSuites []ECHCipher

	// InnerLen overrides the default dynamic padding calculation if not nil.
	//
	// It receives the encoded length of the inner ClientHello and the server
	// name, and returns the inner length to use, excluding the AEAD tag.
	//
	// The AEAD tag length is added on top automatically.
	InnerLen func(encodedLen uint16, serverName string) uint16

	// MaxNameLength is the maximum server name length used by the default dynamic
	// padding calculation.
	//
	// If not zero, the inner ClientHello is padded so that the server name is
	// extended to MaxNameLength and the resulting length is aligned with
	// N = 31 - ((L - 1) % 32), as recommended by RFC 9849.
	MaxNameLength uint8

	// InnerLens is the candidate list of inner lengths to pick if not using dynamic
	// padding.
	//
	// If empty, the default value is used.
	//
	// The AEAD tag length is added on top automatically.
	InnerLens []uint16
}

func (config *ECHDummyConfig) Clone() *ECHDummyConfig {
	if config == nil {
		return nil
	}

	return &ECHDummyConfig{
		Disabled:      config.Disabled,
		ConfigIds:     slices.Clone(config.ConfigIds),
		CipherSuites:  slices.Clone(config.CipherSuites),
		InnerLen:      config.InnerLen,
		MaxNameLength: config.MaxNameLength,
		InnerLens:     slices.Clone(config.InnerLens),
	}
}

func (config *ECHDummyConfig) pickConfigId() uint8 {
	if len(config.ConfigIds) <= 0 {
		return uint8(rand.Crypto.IntN(0xff + 1))
	}

	return config.ConfigIds[rand.Crypto.IntN(len(config.ConfigIds))]
}

func (config *ECHDummyConfig) pickCipherSuite() ECHCipher {
	if len(config.CipherSuites) <= 0 {
		return ECHCipher{KEM: hpke.DHKEM(ecdh.X25519()), KDF: hpke.HKDFSHA256(), AEAD: hpke.AES128GCM()}
	}

	return config.CipherSuites[rand.Crypto.IntN(len(config.CipherSuites))]
}

func (config *ECHDummyConfig) pickInnerLen() uint16 {
	if len(config.InnerLens) <= 0 {
		return 128
	}

	return config.InnerLens[rand.Crypto.IntN(len(config.InnerLens))]
}

func generateAndUpdateOuterECHExtension(rand io.Reader, outer *clientHelloMsg, dummyConfig *ECHDummyConfig) error {
	if dummyConfig.Disabled {
		return nil
	}
	if dummyConfig.InnerLen != nil || dummyConfig.MaxNameLength != 0 {
		return nil
	}

	id := dummyConfig.pickConfigId()
	suite := dummyConfig.pickCipherSuite()
	length := dummyConfig.pickInnerLen()

	dummyKey, err := suite.KEM.GenerateKey()
	if err != nil {
		return fmt.Errorf("tls: grease ech: %s", err)
	}
	dummyPublicKey := dummyKey.PublicKey().Bytes()

	var overhead uint16
	switch suite.AEAD.ID() {
	case hpke.AES128GCM().ID(), hpke.AES256GCM().ID(), hpke.ChaCha20Poly1305().ID():
		overhead = 16
	default:
		return fmt.Errorf("tls: grease ech: invalid aead %#x", suite.AEAD.ID())
	}
	length += overhead

	payload := make([]byte, length)
	if _, err := io.ReadFull(rand, payload); err != nil {
		return fmt.Errorf("tls: grease ech: %s", err)
	}

	outer.encryptedClientHello, err = generateOuterECHExt(id, suite.KDF.ID(), suite.AEAD.ID(), dummyPublicKey, payload)
	if err != nil {
		return err
	}
	return nil
}

func makeClientHelloExtensions(hello *clientHelloMsg, exts []Extension) error {
	hello.exts = exts

	maxVersion := hello.supportedVersions[0]
	minVersion := hello.supportedVersions[len(hello.supportedVersions)-1]
	initialExtensions(exts, minVersion, maxVersion)
	return nil
}

func calculateInnerClientHello(inner *clientHelloMsg, maxNameLength int) int {
	encodedLen := inner.getLength(true, false) - 4

	var paddingLen int
	if inner.serverName != "" {
		paddingLen = max(0, maxNameLength-len(inner.serverName))
	} else {
		paddingLen = maxNameLength + 9
	}
	paddingLen += 31 - ((encodedLen + paddingLen - 1) % 32)

	return encodedLen + paddingLen
}

func (c *Config) setupDummyECH(outer *clientHelloMsg) error {
	if len(outer.encryptedClientHello) != 0 {
		return nil
	}

	echConfig := c.echConfig()
	if echConfig == nil || echConfig.Dummy == nil {
		return nil
	}

	dummyConfig := echConfig.Dummy
	if dummyConfig.Disabled {
		return nil
	}

	id := dummyConfig.pickConfigId()
	suite := dummyConfig.pickCipherSuite()

	dummyKey, err := suite.KEM.GenerateKey()
	if err != nil {
		return fmt.Errorf("tls: grease ech: %s", err)
	}
	dummyPublicKey := dummyKey.PublicKey().Bytes()

	var overhead int
	switch suite.AEAD.ID() {
	case hpke.AES128GCM().ID(), hpke.AES256GCM().ID(), hpke.ChaCha20Poly1305().ID():
		overhead = 16
	default:
		return fmt.Errorf("tls: grease ech: invalid aead %#x", suite.AEAD.ID())
	}

	inner := outer.clone()
	setupECH(inner, echConfig)
	makeClientHelloExtensions(inner, c.echInnerExtensions())
	c.setupClientHelloExtensions(outer, inner)
	c.updateClientHelloPadding(inner, false)

	var length int
	switch {
	case dummyConfig.InnerLen != nil:
		length = int(dummyConfig.InnerLen(uint16(inner.getLength(true, false)-4), c.ServerName))
	default:
		length = calculateInnerClientHello(inner, int(dummyConfig.MaxNameLength))
	}
	length += overhead

	payload := make([]byte, length)
	if _, err := io.ReadFull(c.rand(), payload); err != nil {
		return fmt.Errorf("tls: grease ech: %s", err)
	}

	outer.encryptedClientHello, err = generateOuterECHExt(id, suite.KDF.ID(), suite.AEAD.ID(), dummyPublicKey, payload)
	if err != nil {
		return err
	}
	return nil
}
