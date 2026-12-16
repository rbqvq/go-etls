// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"bytes"
	"slices"

	"gitlab.com/go-extension/rand"
	"gitlab.com/go-extension/tls/extensions"
)

type clientHelloMsgExtra struct {
	echOuterExts      []uint16
	echCompressedExts []Extension
	exts              []Extension
}

func (m *clientHelloMsg) isInnerHello() bool {
	return bytes.Equal(m.encryptedClientHello, []byte{1})
}

func (m *clientHelloMsg) echOuterExtensions(compressed []Extension) []uint16 {
	// Note that any extension that can be compressed during ECH must be
	// contiguous. If any additional extensions are to be compressed they must
	// be added to the following block, so that they can be properly
	// decompressed on the other side.
	var echOuterExts []uint16

	for i := range compressed {
		switch compressed[i].(type) {
		case *extensions.ServerNameIndication:
			if len(m.serverName) == 0 {
				continue
			}
			echOuterExts = append(echOuterExts, extensionServerName)
		case *extensions.SupportedPoints:
			if len(m.supportedPoints) == 0 {
				continue
			}
			echOuterExts = append(echOuterExts, extensionSupportedPoints)
		case *extensions.SessionTicket:
			if !m.ticketSupported {
				continue
			}
			echOuterExts = append(echOuterExts, extensionSessionTicket)
		case *extensions.RenegotiationInfo:
			if !m.secureRenegotiationSupported {
				continue
			}
			echOuterExts = append(echOuterExts, extensionRenegotiationInfo)
		case *extensions.EncryptThenMAC:
			if !m.encryptThenMAC {
				continue
			}
			echOuterExts = append(echOuterExts, extensionEncryptThenMAC)
		case *extensions.ExtendedMasterSecret:
			if !m.extendedMasterSecret {
				continue
			}
			echOuterExts = append(echOuterExts, extensionExtendedMasterSecret)
		case *extensions.SCT:
			if !m.scts {
				continue
			}
			echOuterExts = append(echOuterExts, extensionSCT)
		case *extensions.EarlyData:
			if !m.earlyData {
				continue
			}
			echOuterExts = append(echOuterExts, extensionEarlyData)
		case *extensions.QUICTransportParameters:
			if m.quicTransportParameters == nil {
				continue
			}
			echOuterExts = append(echOuterExts, extensionQUICTransportParameters)
		case *extensions.EncryptedClientHello:
		case *extensions.StatusRequest:
			if !m.ocspStapling {
				continue
			}
			echOuterExts = append(echOuterExts, extensionStatusRequest)
		case *extensions.SupportedGroups:
			if len(m.supportedCurves) == 0 {
				continue
			}
			echOuterExts = append(echOuterExts, extensionSupportedCurves)
		case *extensions.SignatureAlgorithms:
			if len(m.supportedSignatureAlgorithms) == 0 {
				continue
			}
			echOuterExts = append(echOuterExts, extensionSignatureAlgorithms)
		case *extensions.SignatureAlgorithmsCert:
			if len(m.supportedSignatureAlgorithmsCert) == 0 {
				continue
			}
			echOuterExts = append(echOuterExts, extensionSignatureAlgorithmsCert)
		case *extensions.DelegatedCredentials:
			if len(m.supportedSignatureAlgorithmsDC) == 0 {
				continue
			}
			echOuterExts = append(echOuterExts, extensionDelegatedCredentials)
		case *extensions.ALPN:
			if len(m.alpnProtocols) == 0 {
				continue
			}
			echOuterExts = append(echOuterExts, extensionALPN)
		case *extensions.LegacyALPS:
			if len(m.alpsProtocols) == 0 {
				continue
			}
			echOuterExts = append(echOuterExts, extensionLegacyALPS)
		case *extensions.ALPS:
			if len(m.alpsProtocols) == 0 {
				continue
			}
			echOuterExts = append(echOuterExts, extensionALPS)
		case *extensions.SupportedVersions:
			if len(m.supportedVersions) == 0 {
				continue
			}
			echOuterExts = append(echOuterExts, extensionSupportedVersions)
		case *extensions.CompressedCertificate:
			if len(m.supportedCompressionAlgorithmsCert) == 0 {
				continue
			}
			echOuterExts = append(echOuterExts, extensionCompressCertificate)
		case *extensions.RecordSizeLimit:
			if !m.limitSupported {
				continue
			}
			echOuterExts = append(echOuterExts, extensionRecordSizeLimit)
		case *extensions.Cookie:
			if len(m.cookie) == 0 {
				continue
			}
			echOuterExts = append(echOuterExts, extensionCookie)
		case *extensions.KeyShare:
			if len(m.keyShares) == 0 {
				continue
			}
			echOuterExts = append(echOuterExts, extensionKeyShare)
		case *extensions.PSKModes:
			if len(m.pskModes) == 0 {
				continue
			}
			echOuterExts = append(echOuterExts, extensionPSKModes)
		case *extensions.ECHOuter:
		case *extensions.PreSharedKey:
			if len(m.pskIdentities) == 0 {
				continue
			}
			echOuterExts = append(echOuterExts, extensionPreSharedKey)
		default:
			if !compressed[i].Use(typeClientHello, false) {
				continue
			}
			echOuterExts = append(echOuterExts, compressed[i].ID())
		}
	}

	return echOuterExts
}

func (m *clientHelloMsg) getLength(isInnerHello bool, isUnpadded bool) int {
	var length int
	length += 1 // Type
	length += 3 // Length
	length += 2 // Version

	length += 32 // Random

	// SessionID
	length += 1
	if !isInnerHello {
		length += len(m.sessionId)
	}

	// CipherSuites
	length += 2
	length += len(m.cipherSuites) * 2

	// CompressionMethods
	length += 1
	length += len(m.compressionMethods)

	var extLength int
	for i := range m.exts {
		if isInnerHello && slices.Contains(m.echOuterExts, m.exts[i].ID()) {
			continue
		}

		switch m.exts[i].(type) {
		case *extensions.ServerNameIndication:
			if len(m.serverName) == 0 {
				continue
			}
			extLength += 4

			// RFC 6066, Section 3
			extLength += 2                 // server_name_list length
			extLength += 1                 // name_type = host_name
			extLength += 2                 // host_name length
			extLength += len(m.serverName) // host_name
		case *extensions.StatusRequest:
			if !m.ocspStapling {
				continue
			}
			extLength += 4

			// RFC 4366, Section 3.6
			extLength += 1 // status_type = ocsp
			extLength += 2 // empty responder_id_list
			extLength += 2 // empty request_extensions
		case *extensions.SupportedGroups:
			if len(m.supportedCurves) == 0 {
				continue
			}
			extLength += 4

			// RFC 4492, sections 5.1.1 and RFC 8446, Section 4.2.7
			extLength += 2
			extLength += len(m.supportedCurves) * 2
		case *extensions.SupportedPoints:
			if len(m.supportedPoints) == 0 {
				continue
			}
			extLength += 4

			// RFC 4492, Section 5.1.2
			extLength += 1
			extLength += len(m.supportedPoints)
		case *extensions.SessionTicket:
			if !m.ticketSupported {
				continue
			}
			extLength += 4

			// RFC 5077, Section 3.2
			extLength += len(m.sessionTicket)
		case *extensions.SignatureAlgorithms:
			if len(m.supportedSignatureAlgorithms) == 0 {
				continue
			}
			extLength += 4

			// RFC 5246, Section 7.4.1.4.1
			extLength += 2
			extLength += len(m.supportedSignatureAlgorithms) * 2
		case *extensions.SignatureAlgorithmsCert:
			if len(m.supportedSignatureAlgorithmsCert) == 0 {
				continue
			}
			extLength += 4

			// RFC 8446, Section 4.2.3
			extLength += 2
			extLength += len(m.supportedSignatureAlgorithmsCert) * 2
		case *extensions.DelegatedCredentials:
			if len(m.supportedSignatureAlgorithmsDC) == 0 {
				continue
			}
			extLength += 4

			// RFC 9345, Section 4.1.1
			extLength += 2
			extLength += len(m.supportedSignatureAlgorithmsDC) * 2
		case *extensions.RenegotiationInfo:
			if !m.secureRenegotiationSupported {
				continue
			}
			extLength += 4

			// RFC 5746, Section 3.2
			extLength += 1
			extLength += len(m.secureRenegotiation)
		case *extensions.EncryptThenMAC:
			if !m.encryptThenMAC {
				continue
			}
			extLength += 4

			// RFC 7366
			// empty extension_data
		case *extensions.ExtendedMasterSecret:
			if !m.extendedMasterSecret {
				continue
			}
			extLength += 4

			// RFC 7627
			// empty extension_data
		case *extensions.ALPN:
			if len(m.alpnProtocols) == 0 {
				continue
			}
			extLength += 4

			// RFC 7301, Section 3.1
			extLength += 2
			for _, proto := range m.alpnProtocols {
				extLength += 1
				extLength += len(proto)
			}
		case *extensions.LegacyALPS, *extensions.ALPS:
			if len(m.alpsProtocols) == 0 {
				continue
			}
			extLength += 4

			// draft-vvv-tls-alps-01, Section 4
			extLength += 2
			for _, proto := range m.alpsProtocols {
				extLength += 1
				extLength += len(proto)
			}
		case *extensions.SCT:
			if !m.scts {
				continue
			}
			extLength += 4

			// RFC 6962, Section 3.3.1
			// empty extension_data
		case *extensions.SupportedVersions:
			if len(m.supportedVersions) == 0 {
				continue
			}
			extLength += 4

			// RFC 8446, Section 4.2.1
			extLength += 1
			extLength += len(m.supportedVersions) * 2
		case *extensions.CompressedCertificate:
			if len(m.supportedCompressionAlgorithmsCert) == 0 {
				continue
			}
			extLength += 4

			// RFC 8879, Section 4
			extLength += 1
			extLength += len(m.supportedCompressionAlgorithmsCert) * 2
		case *extensions.RecordSizeLimit:
			if !m.limitSupported {
				continue
			}
			extLength += 4

			// RFC 8449, Section 4
			extLength += 2
		case *extensions.Cookie:
			if len(m.cookie) == 0 {
				continue
			}
			extLength += 4

			// RFC 8446, Section 4.2.2
			extLength += 2
			extLength += len(m.cookie)
		case *extensions.KeyShare:
			if len(m.keyShares) == 0 {
				continue
			}
			extLength += 4

			// RFC 8446, Section 4.2.8
			extLength += 2
			for _, ks := range m.keyShares {
				extLength += 2 // group
				extLength += 2 // key_exchange length
				extLength += len(ks.data)
			}
		case *extensions.EarlyData:
			if !m.earlyData {
				continue
			}
			extLength += 4

			// RFC 8446, Section 4.2.10
			// empty extension_data
		case *extensions.PSKModes:
			if len(m.pskModes) == 0 {
				continue
			}
			extLength += 4

			// RFC 8446, Section 4.2.9
			extLength += 1
			extLength += len(m.pskModes)
		case *extensions.EncryptedClientHello:
			if len(m.encryptedClientHello) == 0 {
				continue
			}
			extLength += 4

			// RFC 9849, Section 5
			extLength += len(m.encryptedClientHello)
		case *extensions.ECHOuter:
			if !isInnerHello {
				continue
			}

			if len(m.echOuterExts) == 0 {
				continue
			}
			extLength += 4

			// RFC 9849, Section 5.1
			extLength += 1 // ech_outer_extensions length
			extLength += 2 * len(m.echOuterExts)
		case *extensions.QUICTransportParameters:
			// marshal zero-length parameters when present
			if m.quicTransportParameters == nil {
				continue
			}
			extLength += 4

			// RFC 9001, Section 8.2
			extLength += len(m.quicTransportParameters)
		case *extensions.PreSharedKey:
			if len(m.pskIdentities) == 0 {
				continue
			}
			extLength += 4

			// pre_shared_key must be the last extension
			// RFC 8446, Section 4.2.11
			extLength += 2
			for _, psk := range m.pskIdentities {
				extLength += 2 // identity length
				extLength += len(psk.label)
				extLength += 4 // obfuscated_ticket_age
			}

			extLength += 2
			for _, binder := range m.pskBinders {
				extLength += 1 // binder length
				extLength += len(binder)
			}
		default:
			if isUnpadded && isExtension[*extensions.Padding](m.exts[i]) {
				continue
			}
			if !m.exts[i].Use(typeClientHello, isInnerHello) {
				continue
			}
			extLength += 4

			extLength += m.exts[i].Len(typeClientHello, isInnerHello)
		}
	}
	if extLength > 0 {
		length += 2
		length += extLength
	}

	return length
}

func (m *clientHelloMsg) updatePaddingExtension(present bool, length uint16) {
	count := 0
	for i := range m.exts {
		extension, ok := m.exts[i].(*extensions.Padding)
		if !ok {
			continue
		}
		count++

		if count > 1 {
			m.exts[i] = nil
			continue
		}

		extension.Present = present
		extension.Length = length
	}

	if count < 2 {
		return
	}

	m.exts = slices.DeleteFunc(m.exts, func(extension Extension) bool {
		return extension == nil
	})
}

// Shuffle extensions to avoid fingerprinting
//
// Introduced in Chrome 106
// - https://github.com/google/boringssl/commit/e9c5d72c09e01a0f71f30f7c3454e5e7f8711476
//
// Link:
// - https://github.com/google/boringssl/blob/main/ssl/extensions.cc (ssl_setup_extension_permutation)
func (m *clientHelloMsg) shuffleExtensions() {
	check := func(i int) bool {
		switch m.exts[i].(type) {
		case *extensions.GREASE:
			// See broingssl/ssl/extensions.cc (ssl_add_clienthello_tlsext, ssl_add_clienthello_tlsext_inner)
			//
			// GREASE_1 always append before all extensions.
			// GREASE_2 always append after all extensions, before the Padding/PSK extension.
		case *extensions.ECHOuter:
			// See broingssl/ssl/extensions.cc (ssl_add_clienthello_tlsext_inner)
			//
			// Inner: Uncompressed | Compressed (ECHOuter) | PSK
		case *extensions.Padding:
			// See broingssl/ssl/extensions.cc (ssl_add_clienthello_tlsext)
			//
			// It always append after all extensions, before the PSK extension.
		case *extensions.PreSharedKey:
			// pre_shared_key must be the last extension.
			//
			// See broingssl/ssl/extensions.cc (ssl_add_clienthello_tlsext, ssl_add_clienthello_tlsext_inner)
			//
			// It always append after all extensions.
		default:
			return true
		}

		return false
	}

	// Shuffle other extensions
	rand.Crypto.Shuffle(len(m.exts), func(i, j int) {
		if !check(i) || !check(j) {
			return
		}

		m.exts[i], m.exts[j] = m.exts[j], m.exts[i]
	})
}

func (m *clientHelloMsg) normalize() {
	var msg clientHelloMsg
	msg.vers = m.vers
	msg.random = m.random
	msg.sessionId = m.sessionId
	msg.cipherSuites = m.cipherSuites
	msg.compressionMethods = m.compressionMethods

	msg.extensions = m.extensions
	msg.clientHelloMsgExtra = m.clientHelloMsgExtra

	for i := range m.exts {
		switch m.exts[i].(type) {
		case *extensions.ServerNameIndication:
			msg.serverName = m.serverName
		case *extensions.SupportedPoints:
			msg.supportedPoints = m.supportedPoints
		case *extensions.SessionTicket:
			msg.ticketSupported = m.ticketSupported
			msg.sessionTicket = m.sessionTicket
		case *extensions.RenegotiationInfo:
			msg.secureRenegotiationSupported = m.secureRenegotiationSupported
			msg.secureRenegotiation = m.secureRenegotiation
		case *extensions.EncryptThenMAC:
			msg.encryptThenMAC = m.encryptThenMAC
		case *extensions.ExtendedMasterSecret:
			msg.extendedMasterSecret = m.extendedMasterSecret
		case *extensions.SCT:
			msg.scts = m.scts
		case *extensions.EarlyData:
			msg.earlyData = m.earlyData
		case *extensions.QUICTransportParameters:
			msg.quicTransportParameters = m.quicTransportParameters
		case *extensions.EncryptedClientHello:
			msg.encryptedClientHello = m.encryptedClientHello
		case *extensions.StatusRequest:
			msg.ocspStapling = m.ocspStapling
		case *extensions.SupportedGroups:
			msg.supportedCurves = m.supportedCurves
		case *extensions.SignatureAlgorithms:
			msg.supportedSignatureAlgorithms = m.supportedSignatureAlgorithms
		case *extensions.SignatureAlgorithmsCert:
			msg.supportedSignatureAlgorithmsCert = m.supportedSignatureAlgorithmsCert
		case *extensions.DelegatedCredentials:
			msg.supportedSignatureAlgorithmsDC = m.supportedSignatureAlgorithmsDC
		case *extensions.ALPN:
			msg.alpnProtocols = m.alpnProtocols
		case *extensions.LegacyALPS, *extensions.ALPS:
			msg.alpsProtocols = m.alpsProtocols
		case *extensions.SupportedVersions:
			msg.supportedVersions = m.supportedVersions
		case *extensions.CompressedCertificate:
			msg.supportedCompressionAlgorithmsCert = m.supportedCompressionAlgorithmsCert
		case *extensions.RecordSizeLimit:
			msg.limitSupported = m.limitSupported
			msg.recordSizeLimit = m.recordSizeLimit
		case *extensions.Cookie:
			msg.cookie = m.cookie
		case *extensions.KeyShare:
			msg.keyShares = m.keyShares
		case *extensions.PSKModes:
			msg.pskModes = m.pskModes
		case *extensions.ECHOuter:
			msg.echOuterExts = m.echOuterExts
		case *extensions.PreSharedKey:
			msg.pskIdentities = m.pskIdentities
			msg.pskBinders = m.pskBinders
		}
	}

	*m = msg
}

type serverHelloMsgExtra struct {
	exts []Extension
}

func (m *serverHelloMsg) normalize() {
	var msg serverHelloMsg
	msg.vers = m.vers
	msg.random = m.random
	msg.sessionId = m.sessionId
	msg.cipherSuite = m.cipherSuite
	msg.compressionMethod = m.compressionMethod

	msg.serverHelloMsgExtra = m.serverHelloMsgExtra

	for i := range m.exts {
		switch m.exts[i].(type) {
		case *extensions.StatusRequest:
			msg.ocspStapling = m.ocspStapling
		case *extensions.SessionTicket:
			msg.ticketSupported = m.ticketSupported
		case *extensions.RenegotiationInfo:
			msg.secureRenegotiationSupported = m.secureRenegotiationSupported
			msg.secureRenegotiation = m.secureRenegotiation
		case *extensions.EncryptThenMAC:
			msg.encryptThenMAC = m.encryptThenMAC
		case *extensions.ExtendedMasterSecret:
			msg.extendedMasterSecret = m.extendedMasterSecret
		case *extensions.ALPN:
			msg.alpnProtocol = m.alpnProtocol
		case *extensions.SCT:
			msg.scts = m.scts
		case *extensions.SupportedVersions:
			msg.supportedVersion = m.supportedVersion
		case *extensions.KeyShare:
			msg.serverShare = m.serverShare
			msg.selectedGroup = m.selectedGroup
		case *extensions.PreSharedKey:
			msg.selectedIdentityPresent = m.selectedIdentityPresent
			msg.selectedIdentity = m.selectedIdentity
		case *extensions.RecordSizeLimit:
			msg.limitSupported = m.limitSupported
			msg.recordSizeLimit = m.recordSizeLimit
		case *extensions.Cookie:
			msg.cookie = m.cookie
		case *extensions.SupportedPoints:
			msg.supportedPoints = m.supportedPoints
		case *extensions.EncryptedClientHello:
			msg.encryptedClientHello = m.encryptedClientHello
		case *extensions.ServerNameIndication:
			msg.serverNameAck = m.serverNameAck
		}
	}

	*m = msg
}

type encryptedExtensionsMsgExtra struct {
	exts []Extension
}

func (m *encryptedExtensionsMsg) normalize() {
	var msg encryptedExtensionsMsg
	msg.encryptedExtensionsMsgExtra = m.encryptedExtensionsMsgExtra

	for i := range m.exts {
		switch m.exts[i].(type) {
		case *extensions.ALPN:
			msg.alpnProtocol = m.alpnProtocol
		case *extensions.LegacyALPS:
			msg.alpnSettingLegacy = m.alpnSettingLegacy
			msg.alpnSetting = m.alpnSetting
		case *extensions.ALPS:
			msg.alpnSettingPresent = m.alpnSettingPresent
			msg.alpnSetting = m.alpnSetting
		case *extensions.QUICTransportParameters:
			msg.quicTransportParameters = m.quicTransportParameters
		case *extensions.EarlyData:
			msg.earlyData = m.earlyData
		case *extensions.RecordSizeLimit:
			msg.limitSupported = m.limitSupported
			msg.recordSizeLimit = m.recordSizeLimit
		case *extensions.EncryptedClientHello:
			msg.echRetryConfigs = m.echRetryConfigs
		case *extensions.ServerNameIndication:
			msg.serverNameAck = m.serverNameAck
		}
	}

	*m = msg
}

type certificateRequestMsgTLS13Extra struct {
	exts []Extension
}

func (m *certificateRequestMsgTLS13) normalize() {
	var msg certificateRequestMsgTLS13
	msg.certificateRequestMsgTLS13Extra = m.certificateRequestMsgTLS13Extra

	for i := range m.exts {
		switch m.exts[i].(type) {
		case *extensions.StatusRequest:
			msg.ocspStapling = m.ocspStapling
		case *extensions.SCT:
			msg.scts = m.scts
		case *extensions.CompressedCertificate:
			msg.supportedCompressionAlgorithmsCert = m.supportedCompressionAlgorithmsCert
		case *extensions.SignatureAlgorithms:
			msg.supportedSignatureAlgorithms = m.supportedSignatureAlgorithms
		case *extensions.SignatureAlgorithmsCert:
			msg.supportedSignatureAlgorithmsCert = m.supportedSignatureAlgorithmsCert
		case *extensions.DelegatedCredentials:
			msg.supportedSignatureAlgorithmsDC = m.supportedSignatureAlgorithmsDC
		case *extensions.CertificateAuthorities:
			msg.certificateAuthorities = m.certificateAuthorities
		}
	}

	*m = msg
}

type certificateMsgTLS13Extra struct {
	exts []Extension
}

func (m *certificateMsgTLS13) normalize() {
	var msg certificateMsgTLS13
	msg.certificate = m.certificate

	msg.certificateMsgTLS13Extra = m.certificateMsgTLS13Extra

	for i := range m.exts {
		switch m.exts[i].(type) {
		case *extensions.StatusRequest:
			msg.ocspStapling = m.ocspStapling
		case *extensions.SCT:
			msg.scts = m.scts
		case *extensions.DelegatedCredentials:
			msg.delegatedCredential = m.delegatedCredential
		}
	}

	*m = msg
}

type newSessionTicketMsgTLS13Extra struct {
	exts []Extension
}

func (m *newSessionTicketMsgTLS13) normalize() {
	var msg newSessionTicketMsgTLS13
	msg.lifetime = m.lifetime
	msg.ageAdd = m.ageAdd
	msg.nonce = m.nonce
	msg.label = m.label

	msg.newSessionTicketMsgTLS13Extra = m.newSessionTicketMsgTLS13Extra

	for i := range m.exts {
		switch m.exts[i].(type) {
		case *extensions.EarlyData:
			msg.earlyData = m.earlyData
			msg.maxEarlyData = m.maxEarlyData
		}
	}

	*m = msg
}
