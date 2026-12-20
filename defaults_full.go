// Copyright 2025 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"slices"

	"gitlab.com/go-extension/tls/extensions"
)

func fullCipherSuites(aesGCMPreferred bool) []uint16 {
	cipherSuites := supportedCipherSuites(aesGCMPreferred)
	return slices.DeleteFunc(cipherSuites, func(c uint16) bool {
		return disabledCipherSuites[c]
	})
}

func fullCurvePreferences() []CurveID {
	return []CurveID{
		// ML-KEM 768-bit hybrid
		X25519MLKEM768, SecP256r1MLKEM768, CurveSM2MLKEM768,
		// Kyber 768-bit hybrid
		X25519Kyber768Draft00, SecP256r1Kyber768Draft00, SecP384r1Kyber768OQS,
		// ML-KEM 1024-bit hybrid
		MLKEM1024X448, SecP384r1MLKEM1024,
		// ML-KEM 512-bit hybrid
		MLKEM512X25519, SecP256r1MLKEM512,
		// ML-KEM only
		MLKEM768, MLKEM1024, MLKEM512,
		// classic ECDH
		X448, CurveP384, CurveP521, X25519, CurveP256, CurveSM2,
		// classic FFDH
		FFDHE2048, FFDHE3072, FFDHE4096, FFDHE6144, FFDHE8192,
	}
}

func fullInnerExtensions() []Extension {
	return []Extension{
		&extensions.ServerNameIndication{},
		&extensions.SCT{},
		&extensions.EarlyData{},
		&extensions.QUICTransportParameters{},
		&extensions.EncryptedClientHello{},

		&extensions.ECHOuter{},

		&extensions.PreSharedKey{},
	}
}

func fullOuterExtensions() []Extension {
	return []Extension{
		&extensions.ServerNameIndication{},
		&extensions.SCT{},
		&extensions.EarlyData{},
		&extensions.QUICTransportParameters{},
		&extensions.EncryptedClientHello{},

		&extensions.StatusRequest{},
		&extensions.SupportedGroups{},
		&extensions.SignatureAlgorithms{},
		&extensions.SignatureAlgorithmsCert{},
		&extensions.CertificateAuthorities{},
		&extensions.ALPN{},
		&extensions.SupportedVersions{},
		&extensions.Cookie{},
		&extensions.KeyShare{},
		&extensions.PSKModes{},
		&extensions.ALPS{},
		&extensions.CompressedCertificate{},
		&extensions.DelegatedCredentials{},
		&extensions.CertificateAuthorities{},
		&extensions.RecordSizeLimit{},

		&extensions.Padding{},
	}
}

func fullCompressedExtensions() []Extension {
	return []Extension{
		&extensions.StatusRequest{},
		&extensions.SupportedGroups{},
		&extensions.SignatureAlgorithms{},
		&extensions.SignatureAlgorithmsCert{},
		&extensions.CertificateAuthorities{},
		&extensions.ALPN{},
		&extensions.SupportedVersions{},
		&extensions.Cookie{},
		&extensions.KeyShare{},
		&extensions.PSKModes{},
		&extensions.ALPS{},
		&extensions.CompressedCertificate{},
		&extensions.DelegatedCredentials{},
		&extensions.RecordSizeLimit{},
	}
}

func fullExtensions(isClient bool) []Extension {
	if isClient {
		return fullClientExtensions()
	}

	return fullServerExtensions()
}

func fullClientExtensions() []Extension {
	return []Extension{
		&extensions.ServerNameIndication{},
		&extensions.SupportedPoints{},
		&extensions.SessionTicket{},
		&extensions.RenegotiationInfo{},
		&extensions.ExtendedMasterSecret{},
		&extensions.EncryptThenMAC{},
		&extensions.SCT{},
		&extensions.EarlyData{},
		&extensions.QUICTransportParameters{},
		&extensions.EncryptedClientHello{},

		&extensions.StatusRequest{},
		&extensions.SupportedGroups{},
		&extensions.SignatureAlgorithms{},
		&extensions.SignatureAlgorithmsCert{},
		&extensions.CertificateAuthorities{},
		&extensions.ALPN{},
		&extensions.SupportedVersions{},
		&extensions.Cookie{},
		&extensions.KeyShare{},
		&extensions.PSKModes{},
		&extensions.ALPS{},
		&extensions.CompressedCertificate{},
		&extensions.DelegatedCredentials{},
		&extensions.RecordSizeLimit{},

		&extensions.Padding{},
		&extensions.PreSharedKey{},
	}
}

func fullServerExtensions() []Extension {
	return []Extension{
		&extensions.StatusRequest{},
		&extensions.SessionTicket{},
		&extensions.RenegotiationInfo{},
		&extensions.EncryptThenMAC{},
		&extensions.ExtendedMasterSecret{},
		&extensions.ALPN{},
		&extensions.LegacyALPS{},
		&extensions.ALPS{},
		&extensions.QUICTransportParameters{},
		&extensions.EarlyData{},
		&extensions.SCT{},
		&extensions.CompressedCertificate{},
		&extensions.SignatureAlgorithms{},
		&extensions.SignatureAlgorithmsCert{},
		&extensions.DelegatedCredentials{},
		&extensions.CertificateAuthorities{},
		&extensions.SupportedVersions{},
		&extensions.KeyShare{},
		&extensions.PreSharedKey{},
		&extensions.RecordSizeLimit{},
		&extensions.Cookie{},
		&extensions.SupportedPoints{},
		&extensions.EncryptedClientHello{},
		&extensions.ServerNameIndication{},
	}
}
