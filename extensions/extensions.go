// Copyright 2023 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package extensions

import (
	"golang.org/x/crypto/cryptobyte"
)

var _ Extension = (*implemented)(nil)

type implemented struct{}

func (*implemented) ExtensionId() uint16 {
	panic("calling ExtensionId on embedded method")
}

func (*implemented) Clone() Extension {
	panic("calling Clone on embedded method")
}

func (*implemented) NegotiatedVersion(vers uint16) {}

func (*implemented) Negotiate(messageType uint8, echInner bool) bool {
	return false
}

func (*implemented) Marshal(messageType uint8, echInner bool, b *cryptobyte.Builder) {
}

func (*implemented) Len(messageType uint8, echInner bool) int {
	return 0
}

func (*implemented) Unmarshal(messageType uint8, echAccepted bool, b cryptobyte.String, _ *State) (bool, error) {
	return true, nil
}

type ServerNameIndication struct{ implemented }

func (*ServerNameIndication) ExtensionId() uint16 {
	return extensionServerName
}

func (*ServerNameIndication) Clone() Extension {
	return &ServerNameIndication{}
}

type StatusRequest struct{ implemented }

func (*StatusRequest) ExtensionId() uint16 {
	return extensionStatusRequest
}

func (*StatusRequest) Clone() Extension {
	return &StatusRequest{}
}

type SupportedGroups struct{ implemented }

func (*SupportedGroups) ExtensionId() uint16 {
	return extensionSupportedCurves
}

func (*SupportedGroups) Clone() Extension {
	return &SupportedGroups{}
}

type SupportedPoints struct{ implemented }

func (*SupportedPoints) ExtensionId() uint16 {
	return extensionSupportedPoints
}

func (*SupportedPoints) Clone() Extension {
	return &SupportedPoints{}
}

type SessionTicket struct{ implemented }

func (*SessionTicket) ExtensionId() uint16 {
	return extensionSessionTicket
}

func (*SessionTicket) Clone() Extension {
	return &SessionTicket{}
}

type SignatureAlgorithms struct{ implemented }

func (*SignatureAlgorithms) ExtensionId() uint16 {
	return extensionSignatureAlgorithms
}

func (*SignatureAlgorithms) Clone() Extension {
	return &SignatureAlgorithms{}
}

type SignatureAlgorithmsCert struct{ implemented }

func (*SignatureAlgorithmsCert) ExtensionId() uint16 {
	return extensionSignatureAlgorithmsCert
}

func (*SignatureAlgorithmsCert) Clone() Extension {
	return &SignatureAlgorithmsCert{}
}

type DelegatedCredentials struct{ implemented }

func (*DelegatedCredentials) ExtensionId() uint16 {
	return extensionDelegatedCredentials
}

func (*DelegatedCredentials) Clone() Extension {
	return &DelegatedCredentials{}
}

type RenegotiationInfo struct{ implemented }

func (*RenegotiationInfo) ExtensionId() uint16 {
	return extensionRenegotiationInfo
}

func (*RenegotiationInfo) Clone() Extension {
	return &RenegotiationInfo{}
}

type EncryptThenMac struct{ implemented }

func (*EncryptThenMac) ExtensionId() uint16 {
	return extensionEncryptThenMAC
}

func (*EncryptThenMac) Clone() Extension {
	return &EncryptThenMac{}
}

type ExtendedMasterSecret struct{ implemented }

func (*ExtendedMasterSecret) ExtensionId() uint16 {
	return extensionExtendedMasterSecret
}

func (*ExtendedMasterSecret) Clone() Extension {
	return &ExtendedMasterSecret{}
}

type ALPN struct{ implemented }

func (*ALPN) ExtensionId() uint16 {
	return extensionALPN
}

func (*ALPN) Clone() Extension {
	return &ALPN{}
}

type LegacyALPS struct{ implemented }

func (*LegacyALPS) ExtensionId() uint16 {
	return extensionLegacyALPS
}

func (*LegacyALPS) Clone() Extension {
	return &LegacyALPS{}
}

type ALPS struct{ implemented }

func (*ALPS) ExtensionId() uint16 {
	return extensionALPS
}

func (*ALPS) Clone() Extension {
	return &ALPS{}
}

type SCT struct{ implemented }

func (*SCT) ExtensionId() uint16 {
	return extensionSCT
}

func (*SCT) Clone() Extension {
	return &SCT{}
}

type SupportedVersions struct{ implemented }

func (*SupportedVersions) ExtensionId() uint16 {
	return extensionSupportedVersions
}

func (*SupportedVersions) Clone() Extension {
	return &SupportedVersions{}
}

type CompressedCertificate struct{ implemented }

func (*CompressedCertificate) ExtensionId() uint16 {
	return extensionCompressCertificate
}

func (*CompressedCertificate) Clone() Extension {
	return &CompressedCertificate{}
}

type RecordSizeLimit struct{ implemented }

func (*RecordSizeLimit) ExtensionId() uint16 {
	return extensionRecordSizeLimit
}

func (*RecordSizeLimit) Clone() Extension {
	return &RecordSizeLimit{}
}

type Cookie struct{ implemented }

func (*Cookie) ExtensionId() uint16 {
	return extensionCookie
}

func (*Cookie) Clone() Extension {
	return &Cookie{}
}

type KeyShare struct{ implemented }

func (*KeyShare) ExtensionId() uint16 {
	return extensionKeyShare
}

func (*KeyShare) Clone() Extension {
	return &KeyShare{}
}

type EarlyData struct{ implemented }

func (*EarlyData) ExtensionId() uint16 {
	return extensionEarlyData
}

func (*EarlyData) Clone() Extension {
	return &EarlyData{}
}

type PSKModes struct{ implemented }

func (*PSKModes) ExtensionId() uint16 {
	return extensionPSKModes
}

func (*PSKModes) Clone() Extension {
	return &PSKModes{}
}

type EncryptedClientHello struct{ implemented }

func (*EncryptedClientHello) ExtensionId() uint16 {
	return extensionEncryptedClientHello
}

func (*EncryptedClientHello) Clone() Extension {
	return &EncryptedClientHello{}
}

type ECHOuter struct{ implemented }

func (*ECHOuter) ExtensionId() uint16 {
	return extensionECHOuterExtensions
}

func (*ECHOuter) Clone() Extension {
	return &ECHOuter{}
}

type QUICTransportParameters struct{ implemented }

func (*QUICTransportParameters) ExtensionId() uint16 {
	return extensionQUICTransportParameters
}

func (*QUICTransportParameters) Clone() Extension {
	return &QUICTransportParameters{}
}

type PreSharedKey struct{ implemented }

func (*PreSharedKey) ExtensionId() uint16 {
	return extensionPreSharedKey
}

func (*PreSharedKey) Clone() Extension {
	return &PreSharedKey{}
}

var _ Extension = (*Unimplemented)(nil)

type Unimplemented struct {
	Id   uint16
	Data cryptobyte.String
}

func (extension *Unimplemented) ExtensionId() uint16 {
	return extension.Id
}

func (*Unimplemented) NegotiatedVersion(vers uint16) {}

func (*Unimplemented) Negotiate(messageType uint8, echInner bool) bool {
	return false
}

func (extension *Unimplemented) Marshal(messageType uint8, echInner bool, b *cryptobyte.Builder) {
	b.AddBytes(extension.Data)
}

func (extension *Unimplemented) Len(messageType uint8, echInner bool) int {
	return len(extension.Data)
}

func (extension *Unimplemented) Unmarshal(messageType uint8, echAccepted bool, b cryptobyte.String, _ *State) (bool, error) {
	extension.Data = b
	return true, nil
}

func (extension *Unimplemented) Clone() Extension {
	return &Unimplemented{Id: extension.Id, Data: extension.Data}
}
