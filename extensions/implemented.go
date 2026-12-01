// Copyright 2023 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package extensions

import (
	"gitlab.com/go-extension/tls/constants"
	"golang.org/x/crypto/cryptobyte"
)

var _ Extension = (*implemented)(nil)

type implemented struct{}

func (*implemented) ID() uint16 {
	panic("tls: internal error: ID should not be called on an embedded implemented extension")
}

func (*implemented) Clone() Extension {
	panic("tls: internal error: Clone should not be called on an embedded implemented extension")
}

func (*implemented) Initialize(conn Conn) {}

func (*implemented) Use(messageType uint8, isInnerHello bool) bool {
	return false
}

func (*implemented) Marshal(messageType uint8, isInnerHello bool, b *cryptobyte.Builder) {}

func (*implemented) Len(messageType uint8, isInnerHello bool) int {
	return 0
}

func (*implemented) Unmarshal(messageType uint8, extData cryptobyte.String) (bool, error) {
	return true, nil
}

type ServerNameIndication struct{ implemented }

func (*ServerNameIndication) ID() uint16 {
	return constants.ExtensionServerName
}

func (*ServerNameIndication) Clone() Extension {
	return &ServerNameIndication{}
}

type StatusRequest struct{ implemented }

func (*StatusRequest) ID() uint16 {
	return constants.ExtensionStatusRequest
}

func (*StatusRequest) Clone() Extension {
	return &StatusRequest{}
}

type SupportedGroups struct{ implemented }

func (*SupportedGroups) ID() uint16 {
	return constants.ExtensionSupportedCurves
}

func (*SupportedGroups) Clone() Extension {
	return &SupportedGroups{}
}

type SupportedPoints struct{ implemented }

func (*SupportedPoints) ID() uint16 {
	return constants.ExtensionSupportedPoints
}

func (*SupportedPoints) Clone() Extension {
	return &SupportedPoints{}
}

type SessionTicket struct{ implemented }

func (*SessionTicket) ID() uint16 {
	return constants.ExtensionSessionTicket
}

func (*SessionTicket) Clone() Extension {
	return &SessionTicket{}
}

type SignatureAlgorithms struct{ implemented }

func (*SignatureAlgorithms) ID() uint16 {
	return constants.ExtensionSignatureAlgorithms
}

func (*SignatureAlgorithms) Clone() Extension {
	return &SignatureAlgorithms{}
}

type SignatureAlgorithmsCert struct{ implemented }

func (*SignatureAlgorithmsCert) ID() uint16 {
	return constants.ExtensionSignatureAlgorithmsCert
}

func (*SignatureAlgorithmsCert) Clone() Extension {
	return &SignatureAlgorithmsCert{}
}

type DelegatedCredentials struct{ implemented }

func (*DelegatedCredentials) ID() uint16 {
	return constants.ExtensionDelegatedCredentials
}

func (*DelegatedCredentials) Clone() Extension {
	return &DelegatedCredentials{}
}

type RenegotiationInfo struct{ implemented }

func (*RenegotiationInfo) ID() uint16 {
	return constants.ExtensionRenegotiationInfo
}

func (*RenegotiationInfo) Clone() Extension {
	return &RenegotiationInfo{}
}

type EncryptThenMAC struct{ implemented }

func (*EncryptThenMAC) ID() uint16 {
	return constants.ExtensionEncryptThenMAC
}

func (*EncryptThenMAC) Clone() Extension {
	return &EncryptThenMAC{}
}

type ExtendedMasterSecret struct{ implemented }

func (*ExtendedMasterSecret) ID() uint16 {
	return constants.ExtensionExtendedMasterSecret
}

func (*ExtendedMasterSecret) Clone() Extension {
	return &ExtendedMasterSecret{}
}

type ALPN struct{ implemented }

func (*ALPN) ID() uint16 {
	return constants.ExtensionALPN
}

func (*ALPN) Clone() Extension {
	return &ALPN{}
}

type LegacyALPS struct{ implemented }

func (*LegacyALPS) ID() uint16 {
	return constants.ExtensionLegacyALPS
}

func (*LegacyALPS) Clone() Extension {
	return &LegacyALPS{}
}

type ALPS struct{ implemented }

func (*ALPS) ID() uint16 {
	return constants.ExtensionALPS
}

func (*ALPS) Clone() Extension {
	return &ALPS{}
}

type SCT struct{ implemented }

func (*SCT) ID() uint16 {
	return constants.ExtensionSCT
}

func (*SCT) Clone() Extension {
	return &SCT{}
}

type SupportedVersions struct{ implemented }

func (*SupportedVersions) ID() uint16 {
	return constants.ExtensionSupportedVersions
}

func (*SupportedVersions) Clone() Extension {
	return &SupportedVersions{}
}

type CertificateAuthorities struct{ implemented }

func (*CertificateAuthorities) ID() uint16 {
	return constants.ExtensionCertificateAuthorities
}

func (*CertificateAuthorities) Clone() Extension {
	return &CertificateAuthorities{}
}

type CompressedCertificate struct{ implemented }

func (*CompressedCertificate) ID() uint16 {
	return constants.ExtensionCompressCertificate
}

func (*CompressedCertificate) Clone() Extension {
	return &CompressedCertificate{}
}

type RecordSizeLimit struct{ implemented }

func (*RecordSizeLimit) ID() uint16 {
	return constants.ExtensionRecordSizeLimit
}

func (*RecordSizeLimit) Clone() Extension {
	return &RecordSizeLimit{}
}

type Cookie struct{ implemented }

func (*Cookie) ID() uint16 {
	return constants.ExtensionCookie
}

func (*Cookie) Clone() Extension {
	return &Cookie{}
}

type KeyShare struct{ implemented }

func (*KeyShare) ID() uint16 {
	return constants.ExtensionKeyShare
}

func (*KeyShare) Clone() Extension {
	return &KeyShare{}
}

type EarlyData struct{ implemented }

func (*EarlyData) ID() uint16 {
	return constants.ExtensionEarlyData
}

func (*EarlyData) Clone() Extension {
	return &EarlyData{}
}

type PSKModes struct{ implemented }

func (*PSKModes) ID() uint16 {
	return constants.ExtensionPSKModes
}

func (*PSKModes) Clone() Extension {
	return &PSKModes{}
}

type EncryptedClientHello struct{ implemented }

func (*EncryptedClientHello) ID() uint16 {
	return constants.ExtensionEncryptedClientHello
}

func (*EncryptedClientHello) Clone() Extension {
	return &EncryptedClientHello{}
}

type ECHOuter struct{ implemented }

func (*ECHOuter) ID() uint16 {
	return constants.ExtensionECHOuterExtensions
}

func (*ECHOuter) Clone() Extension {
	return &ECHOuter{}
}

type QUICTransportParameters struct{ implemented }

func (*QUICTransportParameters) ID() uint16 {
	return constants.ExtensionQUICTransportParameters
}

func (*QUICTransportParameters) Clone() Extension {
	return &QUICTransportParameters{}
}

type PreSharedKey struct{ implemented }

func (*PreSharedKey) ID() uint16 {
	return constants.ExtensionPreSharedKey
}

func (*PreSharedKey) Clone() Extension {
	return &PreSharedKey{}
}
