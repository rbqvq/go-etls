// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package constants

// TLS handshake message types.
const (
	TypeHelloRequest          uint8 = 0
	TypeClientHello           uint8 = 1
	TypeServerHello           uint8 = 2
	TypeNewSessionTicket      uint8 = 4
	TypeEndOfEarlyData        uint8 = 5
	TypeEncryptedExtensions   uint8 = 8
	TypeCertificate           uint8 = 11
	TypeServerKeyExchange     uint8 = 12
	TypeCertificateRequest    uint8 = 13
	TypeServerHelloDone       uint8 = 14
	TypeCertificateVerify     uint8 = 15
	TypeClientKeyExchange     uint8 = 16
	TypeFinished              uint8 = 20
	TypeCertificateStatus     uint8 = 22
	TypeKeyUpdate             uint8 = 24
	TypeCompressedCertificate uint8 = 25
)

// TLS extension numbers
const (
	ExtensionServerName              uint16 = 0
	ExtensionStatusRequest           uint16 = 5
	ExtensionSupportedCurves         uint16 = 10 // supported_groups in TLS 1.3, see RFC 8446, Section 4.2.7
	ExtensionSupportedPoints         uint16 = 11
	ExtensionSignatureAlgorithms     uint16 = 13
	ExtensionALPN                    uint16 = 16
	ExtensionSCT                     uint16 = 18
	ExtensionPadding                 uint16 = 21
	ExtensionEncryptThenMAC          uint16 = 22
	ExtensionExtendedMasterSecret    uint16 = 23
	ExtensionCompressCertificate     uint16 = 27
	ExtensionRecordSizeLimit         uint16 = 28
	ExtensionDelegatedCredentials    uint16 = 34
	ExtensionSessionTicket           uint16 = 35
	ExtensionPreSharedKey            uint16 = 41
	ExtensionEarlyData               uint16 = 42
	ExtensionSupportedVersions       uint16 = 43
	ExtensionCookie                  uint16 = 44
	ExtensionPSKModes                uint16 = 45
	ExtensionCertificateAuthorities  uint16 = 47
	ExtensionSignatureAlgorithmsCert uint16 = 50
	ExtensionKeyShare                uint16 = 51
	ExtensionQUICTransportParameters uint16 = 57
	ExtensionLegacyALPS              uint16 = 17513
	ExtensionALPS                    uint16 = 17613
	ExtensionRenegotiationInfo       uint16 = 0xff01
	ExtensionECHOuterExtensions      uint16 = 0xfd00
	ExtensionEncryptedClientHello    uint16 = 0xfe0d
)
