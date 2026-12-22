// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"gitlab.com/go-extension/tls/extensions"
	"golang.org/x/crypto/cryptobyte"
)

// The marshalingFunction type is an adapter to allow the use of ordinary
// functions as cryptobyte.MarshalingValue.
type marshalingFunction func(b *cryptobyte.Builder) error

func (f marshalingFunction) Marshal(b *cryptobyte.Builder) error {
	return f(b)
}

// addBytesWithLength appends a sequence of bytes to the cryptobyte.Builder. If
// the length of the sequence is not the value specified, it produces an error.
func addBytesWithLength(b *cryptobyte.Builder, v []byte, n int) {
	b.AddValue(marshalingFunction(func(b *cryptobyte.Builder) error {
		if len(v) != n {
			return fmt.Errorf("invalid value length: expected %d, got %d", n, len(v))
		}
		b.AddBytes(v)
		return nil
	}))
}

// addUint64 appends a big-endian, 64-bit value to the cryptobyte.Builder.
func addUint64(b *cryptobyte.Builder, v uint64) {
	b.AddUint32(uint32(v >> 32))
	b.AddUint32(uint32(v))
}

// readUint64 decodes a big-endian, 64-bit value into out and advances over it.
// It reports whether the read was successful.
func readUint64(s *cryptobyte.String, out *uint64) bool {
	var hi, lo uint32
	if !s.ReadUint32(&hi) || !s.ReadUint32(&lo) {
		return false
	}
	*out = uint64(hi)<<32 | uint64(lo)
	return true
}

// readUint8LengthPrefixed acts like s.ReadUint8LengthPrefixed, but targets a
// []byte instead of a cryptobyte.String.
func readUint8LengthPrefixed(s *cryptobyte.String, out *[]byte) bool {
	return s.ReadUint8LengthPrefixed((*cryptobyte.String)(out))
}

// readUint16LengthPrefixed acts like s.ReadUint16LengthPrefixed, but targets a
// []byte instead of a cryptobyte.String.
func readUint16LengthPrefixed(s *cryptobyte.String, out *[]byte) bool {
	return s.ReadUint16LengthPrefixed((*cryptobyte.String)(out))
}

// readUint24LengthPrefixed acts like s.ReadUint24LengthPrefixed, but targets a
// []byte instead of a cryptobyte.String.
func readUint24LengthPrefixed(s *cryptobyte.String, out *[]byte) bool {
	return s.ReadUint24LengthPrefixed((*cryptobyte.String)(out))
}

type clientHelloMsg struct {
	original                           []byte
	vers                               uint16
	random                             []byte
	sessionId                          []byte
	cipherSuites                       []uint16
	compressionMethods                 []uint8
	serverName                         string
	ocspStapling                       bool
	supportedCurves                    []CurveID
	supportedPoints                    []uint8
	ticketSupported                    bool
	sessionTicket                      []uint8
	limitSupported                     bool
	recordSizeLimit                    uint16
	supportedCompressionAlgorithmsCert []CertificateCompressionAlgorithm
	supportedSignatureAlgorithms       []SignatureScheme
	supportedSignatureAlgorithmsCert   []SignatureScheme
	supportedSignatureAlgorithmsDC     []SignatureScheme
	secureRenegotiationSupported       bool
	secureRenegotiation                []byte
	encryptThenMAC                     bool
	extendedMasterSecret               bool
	alpnProtocols                      []string
	alpsProtocols                      []string
	scts                               bool
	supportedVersions                  []uint16
	cookie                             []byte
	keyShares                          []keyShare
	earlyData                          bool
	pskModes                           []uint8
	pskIdentities                      []pskIdentity
	pskBinders                         [][]byte
	quicTransportParameters            []byte
	encryptedClientHello               []byte

	// server-side only fields
	usingLegacyALPS bool
	extensions      []uint16

	clientHelloMsgExtra
}

func (m *clientHelloMsg) marshalMsg(isInnerHello bool) ([]byte, error) {
	m.normalize()

	var exts cryptobyte.Builder
	for i := range m.exts {
		if isInnerHello && slices.Contains(m.echOuterExts, m.exts[i].ID()) {
			continue
		}

		switch m.exts[i].(type) {
		case *extensions.ServerNameIndication:
			if len(m.serverName) == 0 {
				continue
			}

			// RFC 6066, Section 3
			exts.AddUint16(extensionServerName)
			exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
				exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
					exts.AddUint8(0) // name_type = host_name
					exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
						exts.AddBytes([]byte(m.serverName))
					})
				})
			})
		case *extensions.SupportedPoints:
			if len(m.supportedPoints) == 0 {
				continue
			}

			// RFC 4492, Section 5.1.2
			exts.AddUint16(extensionSupportedPoints)
			exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
				exts.AddUint8LengthPrefixed(func(exts *cryptobyte.Builder) {
					exts.AddBytes(m.supportedPoints)
				})
			})
		case *extensions.SessionTicket:
			if !m.ticketSupported {
				continue
			}

			// RFC 5077, Section 3.2
			exts.AddUint16(extensionSessionTicket)
			exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
				exts.AddBytes(m.sessionTicket)
			})
		case *extensions.RenegotiationInfo:
			if !m.secureRenegotiationSupported {
				continue
			}

			// RFC 5746, Section 3.2
			exts.AddUint16(extensionRenegotiationInfo)
			exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
				exts.AddUint8LengthPrefixed(func(exts *cryptobyte.Builder) {
					exts.AddBytes(m.secureRenegotiation)
				})
			})
		case *extensions.EncryptThenMAC:
			if !m.encryptThenMAC {
				continue
			}

			// RFC 7366
			exts.AddUint16(extensionEncryptThenMAC)
			exts.AddUint16(0) // empty extension_data
		case *extensions.ExtendedMasterSecret:
			if !m.extendedMasterSecret {
				continue
			}

			// RFC 7627
			exts.AddUint16(extensionExtendedMasterSecret)
			exts.AddUint16(0) // empty extension_data
		case *extensions.SCT:
			if !m.scts {
				continue
			}

			// RFC 6962, Section 3.3.1
			exts.AddUint16(extensionSCT)
			exts.AddUint16(0) // empty extension_data
		case *extensions.EarlyData:
			if !m.earlyData {
				continue
			}

			// RFC 8446, Section 4.2.10
			exts.AddUint16(extensionEarlyData)
			exts.AddUint16(0) // empty extension_data
		case *extensions.QUICTransportParameters:
			// marshal zero-length parameters when present
			if m.quicTransportParameters == nil {
				continue
			}

			// RFC 9001, Section 8.2
			exts.AddUint16(extensionQUICTransportParameters)
			exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
				exts.AddBytes(m.quicTransportParameters)
			})
		case *extensions.EncryptedClientHello:
			if len(m.encryptedClientHello) == 0 {
				continue
			}

			// RFC 9849, Section 5
			exts.AddUint16(extensionEncryptedClientHello)
			exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
				exts.AddBytes(m.encryptedClientHello)
			})
		case *extensions.StatusRequest:
			if !m.ocspStapling {
				continue
			}

			// RFC 4366, Section 3.6
			exts.AddUint16(extensionStatusRequest)
			exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
				exts.AddUint8(1)  // status_type = ocsp
				exts.AddUint16(0) // empty responder_id_list
				exts.AddUint16(0) // empty request_extensions
			})
		case *extensions.SupportedGroups:
			if len(m.supportedCurves) == 0 {
				continue
			}

			// RFC 4492, sections 5.1.1 and RFC 8446, Section 4.2.7
			exts.AddUint16(extensionSupportedCurves)
			exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
				exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
					for _, curve := range m.supportedCurves {
						exts.AddUint16(uint16(curve))
					}
				})
			})
		case *extensions.SignatureAlgorithms:
			if len(m.supportedSignatureAlgorithms) == 0 {
				continue
			}

			// RFC 5246, Section 7.4.1.4.1
			exts.AddUint16(extensionSignatureAlgorithms)
			exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
				exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
					for _, sigAlgo := range m.supportedSignatureAlgorithms {
						exts.AddUint16(uint16(sigAlgo))
					}
				})
			})
		case *extensions.SignatureAlgorithmsCert:
			if len(m.supportedSignatureAlgorithmsCert) == 0 {
				continue
			}

			// RFC 8446, Section 4.2.3
			exts.AddUint16(extensionSignatureAlgorithmsCert)
			exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
				exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
					for _, sigAlgo := range m.supportedSignatureAlgorithmsCert {
						exts.AddUint16(uint16(sigAlgo))
					}
				})
			})
		case *extensions.DelegatedCredentials:
			if len(m.supportedSignatureAlgorithmsDC) == 0 {
				continue
			}

			// RFC 9345, Section 4.1.1
			exts.AddUint16(extensionDelegatedCredentials)
			exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
				exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
					for _, sigAlgo := range m.supportedSignatureAlgorithmsDC {
						exts.AddUint16(uint16(sigAlgo))
					}
				})
			})
		case *extensions.ALPN:
			if len(m.alpnProtocols) == 0 {
				continue
			}

			// RFC 7301, Section 3.1
			exts.AddUint16(extensionALPN)
			exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
				exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
					for _, proto := range m.alpnProtocols {
						exts.AddUint8LengthPrefixed(func(exts *cryptobyte.Builder) {
							exts.AddBytes([]byte(proto))
						})
					}
				})
			})
		case *extensions.LegacyALPS:
			if len(m.alpsProtocols) == 0 {
				continue
			}

			// draft-vvv-tls-alps-01, Section 4
			exts.AddUint16(extensionLegacyALPS)
			exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
				exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
					for _, proto := range m.alpsProtocols {
						exts.AddUint8LengthPrefixed(func(exts *cryptobyte.Builder) {
							exts.AddBytes([]byte(proto))
						})
					}
				})
			})
		case *extensions.ALPS:
			if len(m.alpsProtocols) == 0 {
				continue
			}

			// draft-vvv-tls-alps-01, Section 4
			exts.AddUint16(extensionALPS)
			exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
				exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
					for _, proto := range m.alpsProtocols {
						exts.AddUint8LengthPrefixed(func(exts *cryptobyte.Builder) {
							exts.AddBytes([]byte(proto))
						})
					}
				})
			})
		case *extensions.SupportedVersions:
			if len(m.supportedVersions) == 0 {
				continue
			}

			// RFC 8446, Section 4.2.1
			exts.AddUint16(extensionSupportedVersions)
			exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
				exts.AddUint8LengthPrefixed(func(exts *cryptobyte.Builder) {
					for _, vers := range m.supportedVersions {
						exts.AddUint16(vers)
					}
				})
			})
		case *extensions.CompressedCertificate:
			if len(m.supportedCompressionAlgorithmsCert) == 0 {
				continue
			}

			// RFC 8879, Section 4
			exts.AddUint16(extensionCompressCertificate)
			exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
				exts.AddUint8LengthPrefixed(func(exts *cryptobyte.Builder) {
					for _, algorithm := range m.supportedCompressionAlgorithmsCert {
						exts.AddUint16(uint16(algorithm))
					}
				})
			})
		case *extensions.RecordSizeLimit:
			if !m.limitSupported {
				continue
			}

			// RFC 8449, Section 4
			exts.AddUint16(extensionRecordSizeLimit)
			exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
				exts.AddUint16(m.recordSizeLimit)
			})

		case *extensions.Cookie:
			if len(m.cookie) == 0 {
				continue
			}

			// RFC 8446, Section 4.2.2
			exts.AddUint16(extensionCookie)
			exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
				exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
					exts.AddBytes(m.cookie)
				})
			})
		case *extensions.KeyShare:
			if len(m.keyShares) == 0 {
				continue
			}

			// RFC 8446, Section 4.2.8
			exts.AddUint16(extensionKeyShare)
			exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
				exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
					for _, ks := range m.keyShares {
						exts.AddUint16(uint16(ks.group))
						exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
							exts.AddBytes(ks.data)
						})
					}
				})
			})
		case *extensions.PSKModes:
			if len(m.pskModes) == 0 {
				continue
			}

			// RFC 8446, Section 4.2.9
			exts.AddUint16(extensionPSKModes)
			exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
				exts.AddUint8LengthPrefixed(func(exts *cryptobyte.Builder) {
					exts.AddBytes(m.pskModes)
				})
			})
		case *extensions.ECHOuter:
			if !isInnerHello {
				continue
			}

			if len(m.echOuterExts) == 0 {
				continue
			}

			// RFC 9849, Section 5.1
			exts.AddUint16(extensionECHOuterExtensions)
			exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
				exts.AddUint8LengthPrefixed(func(exts *cryptobyte.Builder) {
					for _, e := range m.echOuterExts {
						exts.AddUint16(e)
					}
				})
			})
		case *extensions.PreSharedKey:
			if len(m.pskIdentities) == 0 {
				continue
			}

			// pre_shared_key must be the last extension
			// RFC 8446, Section 4.2.11
			exts.AddUint16(extensionPreSharedKey)
			exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
				exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
					for _, psk := range m.pskIdentities {
						exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
							exts.AddBytes(psk.label)
						})
						exts.AddUint32(psk.obfuscatedTicketAge)
					}
				})
				exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
					for _, binder := range m.pskBinders {
						exts.AddUint8LengthPrefixed(func(exts *cryptobyte.Builder) {
							exts.AddBytes(binder)
						})
					}
				})
			})
		default:
			if !m.exts[i].Use(typeClientHello, isInnerHello) {
				continue
			}

			exts.AddUint16(m.exts[i].ID())
			exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
				m.exts[i].Marshal(typeClientHello, isInnerHello, exts)
			})
		}
	}

	extBytes, err := exts.Bytes()
	if err != nil {
		return nil, err
	}

	var b cryptobyte.Builder
	b.AddUint8(typeClientHello)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(m.vers)
		addBytesWithLength(b, m.random, 32)
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {
			if !isInnerHello {
				b.AddBytes(m.sessionId)
			}
		})
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			for _, suite := range m.cipherSuites {
				b.AddUint16(suite)
			}
		})
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddBytes(m.compressionMethods)
		})

		if len(extBytes) > 0 {
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddBytes(extBytes)
			})
		}
	})

	return b.Bytes()
}

func (m *clientHelloMsg) marshal() ([]byte, error) {
	return m.marshalMsg(false)
}

// marshalWithoutBinders returns the ClientHello through the
// PreSharedKeyExtension.identities field, according to RFC 8446, Section
// 4.2.11.2. Note that m.pskBinders must be set to slices of the correct length.
func (m *clientHelloMsg) marshalWithoutBinders() ([]byte, error) {
	var bindersLen int
	if len(m.pskIdentities) > 0 {
		bindersLen += 2
		for _, binder := range m.pskBinders {
			bindersLen += 1
			bindersLen += len(binder)
		}
	}

	var fullMessage []byte
	if m.original != nil {
		fullMessage = m.original
	} else {
		var err error
		fullMessage, err = m.marshal()
		if err != nil {
			return nil, err
		}
	}
	return fullMessage[:len(fullMessage)-bindersLen], nil
}

// updateBinders updates the m.pskBinders field. The supplied binders must have
// the same length as the current m.pskBinders.
func (m *clientHelloMsg) updateBinders(pskBinders [][]byte) error {
	if len(pskBinders) != len(m.pskBinders) {
		return errors.New("tls: internal error: pskBinders length mismatch")
	}
	for i := range m.pskBinders {
		if len(pskBinders[i]) != len(m.pskBinders[i]) {
			return errors.New("tls: internal error: pskBinders length mismatch")
		}
	}
	m.pskBinders = pskBinders

	return nil
}

func (m *clientHelloMsg) unmarshal(data []byte) bool {
	*m = clientHelloMsg{original: data}
	s := cryptobyte.String(data)

	if !s.Skip(4) || // message type and uint24 length field
		!s.ReadUint16(&m.vers) || !s.ReadBytes(&m.random, 32) ||
		!readUint8LengthPrefixed(&s, &m.sessionId) {
		return false
	}

	var cipherSuites cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&cipherSuites) {
		return false
	}
	m.cipherSuites = []uint16{}
	m.secureRenegotiationSupported = false
	for !cipherSuites.Empty() {
		var suite uint16
		if !cipherSuites.ReadUint16(&suite) {
			return false
		}
		if suite == scsvRenegotiation {
			m.secureRenegotiationSupported = true
		}
		m.cipherSuites = append(m.cipherSuites, suite)
	}

	if !readUint8LengthPrefixed(&s, &m.compressionMethods) {
		return false
	}

	if s.Empty() {
		// ClientHello is optionally followed by extension data
		return true
	}

	var exts cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&exts) || !s.Empty() {
		return false
	}

	seenExts := make(map[uint16]bool)
	for !exts.Empty() {
		var extension uint16
		var extData cryptobyte.String
		if !exts.ReadUint16(&extension) ||
			!exts.ReadUint16LengthPrefixed(&extData) {
			return false
		}

		if seenExts[extension] {
			return false
		}
		seenExts[extension] = true
		m.extensions = append(m.extensions, extension)

		switch extension {
		case extensionServerName:
			// RFC 6066, Section 3
			var nameList cryptobyte.String
			if !extData.ReadUint16LengthPrefixed(&nameList) || nameList.Empty() {
				return false
			}
			for !nameList.Empty() {
				var nameType uint8
				var serverName cryptobyte.String
				if !nameList.ReadUint8(&nameType) ||
					!nameList.ReadUint16LengthPrefixed(&serverName) ||
					serverName.Empty() {
					return false
				}
				if nameType != 0 {
					continue
				}
				if len(m.serverName) != 0 {
					// Multiple names of the same name_type are prohibited.
					return false
				}
				m.serverName = string(serverName)
				// An SNI value may not include a trailing dot.
				if strings.HasSuffix(m.serverName, ".") {
					return false
				}
			}
			m.exts = append(m.exts, &extensions.ServerNameIndication{})
		case extensionStatusRequest:
			// RFC 4366, Section 3.6
			var statusType uint8
			var ignored cryptobyte.String
			if !extData.ReadUint8(&statusType) ||
				!extData.ReadUint16LengthPrefixed(&ignored) ||
				!extData.ReadUint16LengthPrefixed(&ignored) {
				return false
			}
			m.ocspStapling = statusType == statusTypeOCSP
			m.exts = append(m.exts, &extensions.StatusRequest{})
		case extensionSupportedCurves:
			// RFC 4492, sections 5.1.1 and RFC 8446, Section 4.2.7
			var curves cryptobyte.String
			if !extData.ReadUint16LengthPrefixed(&curves) || curves.Empty() {
				return false
			}
			for !curves.Empty() {
				var curve uint16
				if !curves.ReadUint16(&curve) {
					return false
				}
				m.supportedCurves = append(m.supportedCurves, CurveID(curve))
			}
			m.exts = append(m.exts, &extensions.SupportedGroups{})
		case extensionSupportedPoints:
			// RFC 4492, Section 5.1.2
			if !readUint8LengthPrefixed(&extData, &m.supportedPoints) ||
				len(m.supportedPoints) == 0 {
				return false
			}
			m.exts = append(m.exts, &extensions.SupportedPoints{})
		case extensionSessionTicket:
			// RFC 5077, Section 3.2
			m.ticketSupported = true
			extData.ReadBytes(&m.sessionTicket, len(extData))
			m.exts = append(m.exts, &extensions.SessionTicket{})
		case extensionSignatureAlgorithms:
			// RFC 5246, Section 7.4.1.4.1
			var sigAndAlgs cryptobyte.String
			if !extData.ReadUint16LengthPrefixed(&sigAndAlgs) || sigAndAlgs.Empty() {
				return false
			}
			for !sigAndAlgs.Empty() {
				var sigAndAlg uint16
				if !sigAndAlgs.ReadUint16(&sigAndAlg) {
					return false
				}
				m.supportedSignatureAlgorithms = append(
					m.supportedSignatureAlgorithms, SignatureScheme(sigAndAlg))
			}
			m.exts = append(m.exts, &extensions.SignatureAlgorithms{})
		case extensionSignatureAlgorithmsCert:
			// RFC 8446, Section 4.2.3
			var sigAndAlgs cryptobyte.String
			if !extData.ReadUint16LengthPrefixed(&sigAndAlgs) || sigAndAlgs.Empty() {
				return false
			}
			for !sigAndAlgs.Empty() {
				var sigAndAlg uint16
				if !sigAndAlgs.ReadUint16(&sigAndAlg) {
					return false
				}
				m.supportedSignatureAlgorithmsCert = append(
					m.supportedSignatureAlgorithmsCert, SignatureScheme(sigAndAlg))
			}
			m.exts = append(m.exts, &extensions.SignatureAlgorithmsCert{})
		case extensionDelegatedCredentials:
			// RFC 9345, Section 4.1.1
			var sigAndAlgs cryptobyte.String
			if !extData.ReadUint16LengthPrefixed(&sigAndAlgs) || sigAndAlgs.Empty() {
				return false
			}
			for !sigAndAlgs.Empty() {
				var sigAndAlg uint16
				if !sigAndAlgs.ReadUint16(&sigAndAlg) {
					return false
				}
				m.supportedSignatureAlgorithmsDC = append(
					m.supportedSignatureAlgorithmsDC, SignatureScheme(sigAndAlg))
			}
			m.exts = append(m.exts, &extensions.DelegatedCredentials{})
		case extensionRenegotiationInfo:
			// RFC 5746, Section 3.2
			if !readUint8LengthPrefixed(&extData, &m.secureRenegotiation) {
				return false
			}
			m.secureRenegotiationSupported = true
			m.exts = append(m.exts, &extensions.RenegotiationInfo{})
		case extensionEncryptThenMAC:
			// RFC 7366
			m.encryptThenMAC = true
			m.exts = append(m.exts, &extensions.EncryptThenMAC{})
		case extensionExtendedMasterSecret:
			// RFC 7627
			m.extendedMasterSecret = true
			m.exts = append(m.exts, &extensions.ExtendedMasterSecret{})
		case extensionALPN:
			// RFC 7301, Section 3.1
			var protoList cryptobyte.String
			if !extData.ReadUint16LengthPrefixed(&protoList) || protoList.Empty() {
				return false
			}
			for !protoList.Empty() {
				var proto cryptobyte.String
				if !protoList.ReadUint8LengthPrefixed(&proto) || proto.Empty() {
					return false
				}
				m.alpnProtocols = append(m.alpnProtocols, string(proto))
			}
			m.exts = append(m.exts, &extensions.ALPN{})
		case extensionLegacyALPS:
			var protoList cryptobyte.String
			if !extData.ReadUint16LengthPrefixed(&protoList) || protoList.Empty() {
				return false
			}
			if len(m.alpsProtocols) != 0 {
				// If the client sends both ALPS and Legacy ALPS, the server prefers
				// ALPS and ignores Legacy ALPS.
				m.exts = append(m.exts, &extensions.LegacyALPS{})
				break
			}
			for !protoList.Empty() {
				var proto cryptobyte.String
				if !protoList.ReadUint8LengthPrefixed(&proto) || proto.Empty() {
					return false
				}
				m.alpsProtocols = append(m.alpsProtocols, string(proto))
			}
			m.usingLegacyALPS = true
			m.exts = append(m.exts, &extensions.LegacyALPS{})
		case extensionALPS:
			var protoList cryptobyte.String
			if !extData.ReadUint16LengthPrefixed(&protoList) || protoList.Empty() {
				return false
			}
			if len(m.alpsProtocols) != 0 {
				// If the client sends both ALPS and Legacy ALPS, the server prefers
				// ALPS and ignores Legacy ALPS.
				m.alpsProtocols = m.alpsProtocols[:0]
			}
			for !protoList.Empty() {
				var proto cryptobyte.String
				if !protoList.ReadUint8LengthPrefixed(&proto) || proto.Empty() {
					return false
				}
				m.alpsProtocols = append(m.alpsProtocols, string(proto))
			}
			m.usingLegacyALPS = false
			m.exts = append(m.exts, &extensions.ALPS{})
		case extensionSCT:
			// RFC 6962, Section 3.3.1
			m.scts = true
			m.exts = append(m.exts, &extensions.SCT{})
		case extensionCompressCertificate:
			var compressionList cryptobyte.String
			if !extData.ReadUint8LengthPrefixed(&compressionList) || compressionList.Empty() {
				return false
			}
			for !compressionList.Empty() {
				var compression uint16
				if !compressionList.ReadUint16(&compression) {
					return false
				}
				m.supportedCompressionAlgorithmsCert = append(m.supportedCompressionAlgorithmsCert, CertificateCompressionAlgorithm(compression))
			}
			m.exts = append(m.exts, &extensions.CompressedCertificate{})
		case extensionRecordSizeLimit:
			// RFC 8449, Section 4
			m.limitSupported = true
			if !extData.ReadUint16(&m.recordSizeLimit) {
				return false
			}
			m.exts = append(m.exts, &extensions.RecordSizeLimit{})
		case extensionSupportedVersions:
			// RFC 8446, Section 4.2.1
			var versList cryptobyte.String
			if !extData.ReadUint8LengthPrefixed(&versList) || versList.Empty() {
				return false
			}
			for !versList.Empty() {
				var vers uint16
				if !versList.ReadUint16(&vers) {
					return false
				}
				m.supportedVersions = append(m.supportedVersions, vers)
			}
			m.exts = append(m.exts, &extensions.SupportedVersions{})
		case extensionCookie:
			// RFC 8446, Section 4.2.2
			if !readUint16LengthPrefixed(&extData, &m.cookie) ||
				len(m.cookie) == 0 {
				return false
			}
			m.exts = append(m.exts, &extensions.Cookie{})
		case extensionKeyShare:
			// RFC 8446, Section 4.2.8
			var clientShares cryptobyte.String
			if !extData.ReadUint16LengthPrefixed(&clientShares) {
				return false
			}
			for !clientShares.Empty() {
				var ks keyShare
				if !clientShares.ReadUint16((*uint16)(&ks.group)) ||
					!readUint16LengthPrefixed(&clientShares, &ks.data) ||
					len(ks.data) == 0 {
					return false
				}
				m.keyShares = append(m.keyShares, ks)
			}
			m.exts = append(m.exts, &extensions.KeyShare{})
		case extensionEarlyData:
			// RFC 8446, Section 4.2.10
			m.earlyData = true
			m.exts = append(m.exts, &extensions.EarlyData{})
		case extensionPSKModes:
			// RFC 8446, Section 4.2.9
			if !readUint8LengthPrefixed(&extData, &m.pskModes) {
				return false
			}
			m.exts = append(m.exts, &extensions.PSKModes{})
		case extensionQUICTransportParameters:
			m.quicTransportParameters = make([]byte, len(extData))
			if !extData.CopyBytes(m.quicTransportParameters) {
				return false
			}
			m.exts = append(m.exts, &extensions.QUICTransportParameters{})
		case extensionPreSharedKey:
			// RFC 8446, Section 4.2.11
			if !exts.Empty() {
				return false // pre_shared_key must be the last extension
			}
			var identities cryptobyte.String
			if !extData.ReadUint16LengthPrefixed(&identities) || identities.Empty() {
				return false
			}
			for !identities.Empty() {
				var psk pskIdentity
				if !readUint16LengthPrefixed(&identities, &psk.label) ||
					!identities.ReadUint32(&psk.obfuscatedTicketAge) ||
					len(psk.label) == 0 {
					return false
				}
				m.pskIdentities = append(m.pskIdentities, psk)
			}
			var binders cryptobyte.String
			if !extData.ReadUint16LengthPrefixed(&binders) || binders.Empty() {
				return false
			}
			for !binders.Empty() {
				var binder []byte
				if !readUint8LengthPrefixed(&binders, &binder) ||
					len(binder) == 0 {
					return false
				}
				m.pskBinders = append(m.pskBinders, binder)
			}
			m.exts = append(m.exts, &extensions.PreSharedKey{})
		case extensionEncryptedClientHello:
			if !extData.ReadBytes(&m.encryptedClientHello, len(extData)) {
				return false
			}
			m.exts = append(m.exts, &extensions.EncryptedClientHello{})
		case extensionECHOuterExtensions:
			m.exts = append(m.exts, &extensions.ECHOuter{})
		default:
			var ext Extension
			switch {
			case isGREASE(extension):
				ext = &extensions.GREASE{Type: typeClientHello, Id: extension, Data: extData}
			default:
				ext = &extensions.Unknown{Id: extension, Data: extData}
			}
			m.exts = append(m.exts, ext)
			continue
		}

		if !extData.Empty() {
			return false
		}
	}

	return true
}

func (m *clientHelloMsg) originalBytes() []byte {
	return m.original
}

func (m *clientHelloMsg) clone() *clientHelloMsg {
	return &clientHelloMsg{
		original:           slices.Clone(m.original),
		vers:               m.vers,
		random:             slices.Clone(m.random),
		sessionId:          slices.Clone(m.sessionId),
		cipherSuites:       slices.Clone(m.cipherSuites),
		compressionMethods: slices.Clone(m.compressionMethods),

		// extension data
		serverName:                         m.serverName,
		ocspStapling:                       m.ocspStapling,
		supportedCurves:                    slices.Clone(m.supportedCurves),
		supportedPoints:                    slices.Clone(m.supportedPoints),
		ticketSupported:                    m.ticketSupported,
		sessionTicket:                      slices.Clone(m.sessionTicket),
		limitSupported:                     m.limitSupported,
		recordSizeLimit:                    m.recordSizeLimit,
		supportedCompressionAlgorithmsCert: slices.Clone(m.supportedCompressionAlgorithmsCert),
		supportedSignatureAlgorithms:       slices.Clone(m.supportedSignatureAlgorithms),
		supportedSignatureAlgorithmsCert:   slices.Clone(m.supportedSignatureAlgorithmsCert),
		supportedSignatureAlgorithmsDC:     slices.Clone(m.supportedSignatureAlgorithmsDC),
		secureRenegotiationSupported:       m.secureRenegotiationSupported,
		secureRenegotiation:                slices.Clone(m.secureRenegotiation),
		encryptThenMAC:                     m.encryptThenMAC,
		extendedMasterSecret:               m.extendedMasterSecret,
		alpnProtocols:                      slices.Clone(m.alpnProtocols),
		alpsProtocols:                      slices.Clone(m.alpsProtocols),
		scts:                               m.scts,
		supportedVersions:                  slices.Clone(m.supportedVersions),
		cookie:                             slices.Clone(m.cookie),
		keyShares:                          slices.Clone(m.keyShares),
		earlyData:                          m.earlyData,
		pskModes:                           slices.Clone(m.pskModes),
		pskIdentities:                      slices.Clone(m.pskIdentities),
		pskBinders:                         slices.Clone(m.pskBinders),
		quicTransportParameters:            slices.Clone(m.quicTransportParameters),
		encryptedClientHello:               slices.Clone(m.encryptedClientHello),
		extensions:                         slices.Clone(m.extensions),

		// clientHelloMsgExtra
		echOuterExts:      slices.Clone(m.echOuterExts),
		echCompressedExts: slices.Clone(m.echCompressedExts),
		exts:              slices.Clone(m.exts),
	}
}

type serverHelloMsg struct {
	original                     []byte
	vers                         uint16
	random                       []byte
	sessionId                    []byte
	cipherSuite                  uint16
	compressionMethod            uint8
	ocspStapling                 bool
	ticketSupported              bool
	limitSupported               bool
	recordSizeLimit              uint16
	secureRenegotiationSupported bool
	secureRenegotiation          []byte
	encryptThenMAC               bool
	extendedMasterSecret         bool
	alpnProtocol                 string
	scts                         [][]byte
	supportedVersion             uint16
	serverShare                  keyShare
	selectedIdentityPresent      bool
	selectedIdentity             uint16
	supportedPoints              []uint8
	encryptedClientHello         []byte
	serverNameAck                bool

	// HelloRetryRequest extensions
	cookie        []byte
	selectedGroup CurveID

	serverHelloMsgExtra
}

func (m *serverHelloMsg) marshal() ([]byte, error) {
	m.normalize()

	var exts cryptobyte.Builder
	for i := range m.exts {
		switch m.exts[i].(type) {
		case *extensions.StatusRequest:
			if !m.ocspStapling {
				continue
			}
			exts.AddUint16(extensionStatusRequest)
			exts.AddUint16(0) // empty extension_data
		case *extensions.SessionTicket:
			if !m.ticketSupported {
				continue
			}
			exts.AddUint16(extensionSessionTicket)
			exts.AddUint16(0) // empty extension_data
		case *extensions.RenegotiationInfo:
			if !m.secureRenegotiationSupported {
				continue
			}
			exts.AddUint16(extensionRenegotiationInfo)
			exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
				exts.AddUint8LengthPrefixed(func(exts *cryptobyte.Builder) {
					exts.AddBytes(m.secureRenegotiation)
				})
			})
		case *extensions.EncryptThenMAC:
			if !m.encryptThenMAC {
				continue
			}
			exts.AddUint16(extensionEncryptThenMAC)
			exts.AddUint16(0) // empty extension_data
		case *extensions.ExtendedMasterSecret:
			if !m.extendedMasterSecret {
				continue
			}
			exts.AddUint16(extensionExtendedMasterSecret)
			exts.AddUint16(0) // empty extension_data
		case *extensions.ALPN:
			if len(m.alpnProtocol) == 0 {
				continue
			}
			exts.AddUint16(extensionALPN)
			exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
				exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
					exts.AddUint8LengthPrefixed(func(exts *cryptobyte.Builder) {
						exts.AddBytes([]byte(m.alpnProtocol))
					})
				})
			})
		case *extensions.SCT:
			if len(m.scts) == 0 {
				continue
			}
			exts.AddUint16(extensionSCT)
			exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
				exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
					for _, sct := range m.scts {
						exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
							exts.AddBytes(sct)
						})
					}
				})
			})
		case *extensions.SupportedVersions:
			if m.supportedVersion == 0 {
				continue
			}
			exts.AddUint16(extensionSupportedVersions)
			exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
				exts.AddUint16(m.supportedVersion)
			})
		case *extensions.KeyShare:
			switch {
			case m.serverShare.group != 0:
				exts.AddUint16(extensionKeyShare)
				exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
					exts.AddUint16(uint16(m.serverShare.group))
					exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
						exts.AddBytes(m.serverShare.data)
					})
				})
			case m.selectedGroup != 0:
				exts.AddUint16(extensionKeyShare)
				exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
					exts.AddUint16(uint16(m.selectedGroup))
				})
			}
		case *extensions.PreSharedKey:
			if !m.selectedIdentityPresent {
				continue
			}
			exts.AddUint16(extensionPreSharedKey)
			exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
				exts.AddUint16(m.selectedIdentity)
			})
		case *extensions.RecordSizeLimit:
			if !m.limitSupported {
				continue
			}

			// RFC 8449, Section 4
			exts.AddUint16(extensionRecordSizeLimit)
			exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
				exts.AddUint16(m.recordSizeLimit)
			})
		case *extensions.Cookie:
			if len(m.cookie) == 0 {
				continue
			}
			exts.AddUint16(extensionCookie)
			exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
				exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
					exts.AddBytes(m.cookie)
				})
			})
		case *extensions.SupportedPoints:
			if len(m.supportedPoints) == 0 {
				continue
			}
			exts.AddUint16(extensionSupportedPoints)
			exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
				exts.AddUint8LengthPrefixed(func(exts *cryptobyte.Builder) {
					exts.AddBytes(m.supportedPoints)
				})
			})
		case *extensions.EncryptedClientHello:
			if len(m.encryptedClientHello) == 0 {
				continue
			}
			exts.AddUint16(extensionEncryptedClientHello)
			exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
				exts.AddBytes(m.encryptedClientHello)
			})
		case *extensions.ServerNameIndication:
			if !m.serverNameAck {
				continue
			}
			exts.AddUint16(extensionServerName)
			exts.AddUint16(0)
		default:
			if !m.exts[i].Use(typeServerHello, false) {
				continue
			}
			exts.AddUint16(m.exts[i].ID())
			exts.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
				m.exts[i].Marshal(typeServerHello, false, exts)
			})
		}
	}

	extBytes, err := exts.Bytes()
	if err != nil {
		return nil, err
	}

	var b cryptobyte.Builder
	b.AddUint8(typeServerHello)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(m.vers)
		addBytesWithLength(b, m.random, 32)
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddBytes(m.sessionId)
		})
		b.AddUint16(m.cipherSuite)
		b.AddUint8(m.compressionMethod)

		if len(extBytes) > 0 {
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddBytes(extBytes)
			})
		}
	})

	return b.Bytes()
}

func (m *serverHelloMsg) unmarshal(data []byte) bool {
	*m = serverHelloMsg{original: data}
	s := cryptobyte.String(data)

	if !s.Skip(4) || // message type and uint24 length field
		!s.ReadUint16(&m.vers) || !s.ReadBytes(&m.random, 32) ||
		!readUint8LengthPrefixed(&s, &m.sessionId) ||
		!s.ReadUint16(&m.cipherSuite) ||
		!s.ReadUint8(&m.compressionMethod) {
		return false
	}

	if s.Empty() {
		// ServerHello is optionally followed by extension data
		return true
	}

	var exts cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&exts) || !s.Empty() {
		return false
	}

	seenExts := make(map[uint16]bool)
	for !exts.Empty() {
		var extension uint16
		var extData cryptobyte.String
		if !exts.ReadUint16(&extension) ||
			!exts.ReadUint16LengthPrefixed(&extData) {
			return false
		}

		if seenExts[extension] {
			return false
		}
		seenExts[extension] = true

		switch extension {
		case extensionStatusRequest:
			m.ocspStapling = true
			m.exts = append(m.exts, &extensions.StatusRequest{})
		case extensionSessionTicket:
			m.ticketSupported = true
			m.exts = append(m.exts, &extensions.SessionTicket{})
		case extensionRenegotiationInfo:
			if !readUint8LengthPrefixed(&extData, &m.secureRenegotiation) {
				return false
			}
			m.secureRenegotiationSupported = true
			m.exts = append(m.exts, &extensions.RenegotiationInfo{})
		case extensionEncryptThenMAC:
			// RFC 7366
			m.encryptThenMAC = true
			m.exts = append(m.exts, &extensions.EncryptThenMAC{})
		case extensionExtendedMasterSecret:
			m.extendedMasterSecret = true
			m.exts = append(m.exts, &extensions.ExtendedMasterSecret{})
		case extensionALPN:
			var protoList cryptobyte.String
			if !extData.ReadUint16LengthPrefixed(&protoList) || protoList.Empty() {
				return false
			}
			var proto cryptobyte.String
			if !protoList.ReadUint8LengthPrefixed(&proto) ||
				proto.Empty() || !protoList.Empty() {
				return false
			}
			m.alpnProtocol = string(proto)
			m.exts = append(m.exts, &extensions.ALPN{})
		case extensionSCT:
			var sctList cryptobyte.String
			if !extData.ReadUint16LengthPrefixed(&sctList) || sctList.Empty() {
				return false
			}
			for !sctList.Empty() {
				var sct []byte
				if !readUint16LengthPrefixed(&sctList, &sct) ||
					len(sct) == 0 {
					return false
				}
				m.scts = append(m.scts, sct)
			}
			m.exts = append(m.exts, &extensions.SCT{})
		case extensionSupportedVersions:
			if !extData.ReadUint16(&m.supportedVersion) {
				return false
			}
			m.exts = append(m.exts, &extensions.SupportedVersions{})
		case extensionRecordSizeLimit:
			// RFC 8449, Section 4
			m.limitSupported = true
			if !extData.ReadUint16(&m.recordSizeLimit) {
				return false
			}
			m.exts = append(m.exts, &extensions.RecordSizeLimit{})
		case extensionCookie:
			if !readUint16LengthPrefixed(&extData, &m.cookie) ||
				len(m.cookie) == 0 {
				return false
			}
			m.exts = append(m.exts, &extensions.Cookie{})
		case extensionKeyShare:
			// This extension has different formats in SH and HRR, accept either
			// and let the handshake logic decide. See RFC 8446, Section 4.2.8.
			if len(extData) == 2 {
				if !extData.ReadUint16((*uint16)(&m.selectedGroup)) {
					return false
				}
			} else {
				if !extData.ReadUint16((*uint16)(&m.serverShare.group)) ||
					!readUint16LengthPrefixed(&extData, &m.serverShare.data) {
					return false
				}
			}
			m.exts = append(m.exts, &extensions.KeyShare{})
		case extensionPreSharedKey:
			m.selectedIdentityPresent = true
			if !extData.ReadUint16(&m.selectedIdentity) {
				return false
			}
			m.exts = append(m.exts, &extensions.PreSharedKey{})
		case extensionSupportedPoints:
			// RFC 4492, Section 5.1.2
			if !readUint8LengthPrefixed(&extData, &m.supportedPoints) ||
				len(m.supportedPoints) == 0 {
				return false
			}
			m.exts = append(m.exts, &extensions.SupportedPoints{})
		case extensionEncryptedClientHello: // encrypted_client_hello
			m.encryptedClientHello = make([]byte, len(extData))
			if !extData.CopyBytes(m.encryptedClientHello) {
				return false
			}
			m.exts = append(m.exts, &extensions.EncryptedClientHello{})
		case extensionServerName:
			if len(extData) != 0 {
				return false
			}
			m.serverNameAck = true
			m.exts = append(m.exts, &extensions.ServerNameIndication{})
		default:
			var ext Extension
			switch {
			case isGREASE(extension):
				ext = &extensions.GREASE{Type: typeServerHello, Id: extension, Data: extData}
			default:
				ext = &extensions.Unknown{Id: extension, Data: extData}
			}
			m.exts = append(m.exts, ext)
			continue
		}

		if !extData.Empty() {
			return false
		}
	}

	return true
}

func (m *serverHelloMsg) originalBytes() []byte {
	return m.original
}

type encryptedExtensionsMsg struct {
	alpnProtocol            string
	alpnSettingLegacy       bool
	alpnSettingPresent      bool
	alpnSetting             []byte
	quicTransportParameters []byte
	earlyData               bool
	echRetryConfigs         []byte
	limitSupported          bool
	recordSizeLimit         uint16
	serverNameAck           bool

	encryptedExtensionsMsgExtra
}

func (m *encryptedExtensionsMsg) marshal() ([]byte, error) {
	m.normalize()

	var b cryptobyte.Builder
	b.AddUint8(typeEncryptedExtensions)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			for i := range m.exts {
				switch m.exts[i].(type) {
				case *extensions.ALPN:
					if len(m.alpnProtocol) == 0 {
						continue
					}

					b.AddUint16(extensionALPN)
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
							b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {
								b.AddBytes([]byte(m.alpnProtocol))
							})
						})
					})
				case *extensions.LegacyALPS:
					if !m.alpnSettingLegacy {
						continue
					}

					b.AddUint16(extensionLegacyALPS)
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						b.AddBytes([]byte(m.alpnSetting))
					})
				case *extensions.ALPS:
					if !m.alpnSettingPresent {
						continue
					}

					b.AddUint16(extensionALPS)
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						b.AddBytes([]byte(m.alpnSetting))
					})
				case *extensions.QUICTransportParameters:
					// marshal zero-length parameters when present
					if m.quicTransportParameters == nil {
						continue
					}

					// RFC 9001, Section 8.2
					b.AddUint16(extensionQUICTransportParameters)
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						b.AddBytes(m.quicTransportParameters)
					})
				case *extensions.EarlyData:
					if !m.earlyData {
						continue
					}
					// RFC 8446, Section 4.2.10
					b.AddUint16(extensionEarlyData)
					b.AddUint16(0) // empty extension_data
				case *extensions.RecordSizeLimit:
					if !m.limitSupported {
						continue
					}
					// RFC 8449, Section 4
					b.AddUint16(extensionRecordSizeLimit)
					b.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
						exts.AddUint16(m.recordSizeLimit)
					})
				case *extensions.EncryptedClientHello:
					if len(m.echRetryConfigs) == 0 {
						continue
					}
					b.AddUint16(extensionEncryptedClientHello)
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						b.AddBytes(m.echRetryConfigs)
					})
				case *extensions.ServerNameIndication:
					if !m.serverNameAck {
						continue
					}
					b.AddUint16(extensionServerName)
					b.AddUint16(0) // empty extension_data
				default:
					if !m.exts[i].Use(typeEncryptedExtensions, false) {
						continue
					}

					b.AddUint16(m.exts[i].ID())
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						m.exts[i].Marshal(typeEncryptedExtensions, false, b)
					})
				}
			}
		})
	})

	return b.Bytes()
}

func (m *encryptedExtensionsMsg) unmarshal(data []byte) bool {
	*m = encryptedExtensionsMsg{}
	s := cryptobyte.String(data)

	var exts cryptobyte.String
	if !s.Skip(4) || // message type and uint24 length field
		!s.ReadUint16LengthPrefixed(&exts) || !s.Empty() {
		return false
	}

	seenExts := make(map[uint16]bool)
	for !exts.Empty() {
		var extension uint16
		var extData cryptobyte.String
		if !exts.ReadUint16(&extension) ||
			!exts.ReadUint16LengthPrefixed(&extData) {
			return false
		}

		if seenExts[extension] {
			return false
		}
		seenExts[extension] = true

		switch extension {
		case extensionALPN:
			var protoList cryptobyte.String
			if !extData.ReadUint16LengthPrefixed(&protoList) || protoList.Empty() {
				return false
			}
			var proto cryptobyte.String
			if !protoList.ReadUint8LengthPrefixed(&proto) ||
				proto.Empty() || !protoList.Empty() {
				return false
			}
			m.alpnProtocol = string(proto)
			m.exts = append(m.exts, &extensions.ALPN{})
		case extensionLegacyALPS:
			m.alpnSettingLegacy = true
			m.alpnSetting = extData
			m.exts = append(m.exts, &extensions.LegacyALPS{})
			continue
		case extensionALPS:
			m.alpnSettingPresent = true
			m.alpnSetting = extData
			m.exts = append(m.exts, &extensions.ALPS{})
			continue
		case extensionQUICTransportParameters:
			m.quicTransportParameters = make([]byte, len(extData))
			if !extData.CopyBytes(m.quicTransportParameters) {
				return false
			}
			m.exts = append(m.exts, &extensions.QUICTransportParameters{})
		case extensionEarlyData:
			m.earlyData = true
			m.exts = append(m.exts, &extensions.EarlyData{})
		case extensionRecordSizeLimit:
			// RFC 8449, Section 4
			m.limitSupported = true
			if !extData.ReadUint16(&m.recordSizeLimit) {
				return false
			}
			m.exts = append(m.exts, &extensions.RecordSizeLimit{})
		case extensionEncryptedClientHello:
			m.echRetryConfigs = make([]byte, len(extData))
			if !extData.CopyBytes(m.echRetryConfigs) {
				return false
			}
			m.exts = append(m.exts, &extensions.EncryptedClientHello{})
		case extensionServerName:
			if len(extData) != 0 {
				return false
			}
			m.serverNameAck = true
			m.exts = append(m.exts, &extensions.ServerNameIndication{})
		default:
			var ext Extension
			switch {
			case isGREASE(extension):
				ext = &extensions.GREASE{Type: typeEncryptedExtensions, Id: extension, Data: extData}
			default:
				ext = &extensions.Unknown{Id: extension, Data: extData}
			}
			m.exts = append(m.exts, ext)
			continue
		}

		if !extData.Empty() {
			return false
		}
	}

	return true
}

type endOfEarlyDataMsg struct{}

func (m *endOfEarlyDataMsg) marshal() ([]byte, error) {
	var b cryptobyte.Builder
	b.AddUint8(typeEndOfEarlyData)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {})

	return b.Bytes()
}

func (m *endOfEarlyDataMsg) unmarshal(data []byte) bool {
	s := cryptobyte.String(data)

	if !s.Skip(4) { // message type and uint24 length field
		return false
	}
	return s.Empty()
}

type keyUpdateMsg struct {
	updateRequested bool
}

func (m *keyUpdateMsg) marshal() ([]byte, error) {
	var b cryptobyte.Builder
	b.AddUint8(typeKeyUpdate)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		if m.updateRequested {
			b.AddUint8(1)
		} else {
			b.AddUint8(0)
		}
	})

	return b.Bytes()
}

func (m *keyUpdateMsg) unmarshal(data []byte) bool {
	s := cryptobyte.String(data)

	var updateRequested uint8
	if !s.Skip(4) || // message type and uint24 length field
		!s.ReadUint8(&updateRequested) || !s.Empty() {
		return false
	}
	switch updateRequested {
	case 0:
		m.updateRequested = false
	case 1:
		m.updateRequested = true
	default:
		return false
	}
	return true
}

type newSessionTicketMsgTLS13 struct {
	lifetime     uint32
	ageAdd       uint32
	nonce        []byte
	label        []byte
	earlyData    bool
	maxEarlyData uint32

	newSessionTicketMsgTLS13Extra
}

func (m *newSessionTicketMsgTLS13) marshal() ([]byte, error) {
	m.normalize()

	var b cryptobyte.Builder
	b.AddUint8(typeNewSessionTicket)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint32(m.lifetime)
		b.AddUint32(m.ageAdd)
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddBytes(m.nonce)
		})
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddBytes(m.label)
		})

		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			for i := range m.exts {
				switch m.exts[i].(type) {
				case *extensions.EarlyData:
					if !m.earlyData {
						continue
					}
					b.AddUint16(extensionEarlyData)
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						b.AddUint32(m.maxEarlyData)
					})
				default:
					if !m.exts[i].Use(typeNewSessionTicket, false) {
						continue
					}
					b.AddUint16(m.exts[i].ID())
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						m.exts[i].Marshal(typeNewSessionTicket, false, b)
					})
				}
			}
		})
	})

	return b.Bytes()
}

func (m *newSessionTicketMsgTLS13) unmarshal(data []byte) bool {
	*m = newSessionTicketMsgTLS13{}
	s := cryptobyte.String(data)

	var exts cryptobyte.String
	if !s.Skip(4) || // message type and uint24 length field
		!s.ReadUint32(&m.lifetime) ||
		!s.ReadUint32(&m.ageAdd) ||
		!readUint8LengthPrefixed(&s, &m.nonce) ||
		!readUint16LengthPrefixed(&s, &m.label) ||
		!s.ReadUint16LengthPrefixed(&exts) ||
		!s.Empty() {
		return false
	}

	for !exts.Empty() {
		var extension uint16
		var extData cryptobyte.String
		if !exts.ReadUint16(&extension) ||
			!exts.ReadUint16LengthPrefixed(&extData) {
			return false
		}

		switch extension {
		case extensionEarlyData:
			m.earlyData = true
			if !extData.ReadUint32(&m.maxEarlyData) {
				return false
			}
			m.exts = append(m.exts, &extensions.EarlyData{})
		default:
			var ext Extension
			switch {
			case isGREASE(extension):
				ext = &extensions.GREASE{Type: typeNewSessionTicket, Id: extension, Data: extData}
			default:
				ext = &extensions.Unknown{Id: extension, Data: extData}
			}
			m.exts = append(m.exts, ext)
			continue
		}

		if !extData.Empty() {
			return false
		}
	}

	return true
}

type certificateRequestMsgTLS13 struct {
	ocspStapling                       bool
	scts                               bool
	supportedCompressionAlgorithmsCert []CertificateCompressionAlgorithm
	supportedSignatureAlgorithms       []SignatureScheme
	supportedSignatureAlgorithmsCert   []SignatureScheme
	supportedSignatureAlgorithmsDC     []SignatureScheme
	certificateAuthorities             [][]byte

	certificateRequestMsgTLS13Extra
}

func (m *certificateRequestMsgTLS13) marshal() ([]byte, error) {
	m.normalize()

	var b cryptobyte.Builder
	b.AddUint8(typeCertificateRequest)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		// certificate_request_context (SHALL be zero length unless used for
		// post-handshake authentication)
		b.AddUint8(0)

		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			for i := range m.exts {
				switch m.exts[i].(type) {
				case *extensions.StatusRequest:
					if !m.ocspStapling {
						continue
					}
					b.AddUint16(extensionStatusRequest)
					b.AddUint16(0) // empty extension_data
				case *extensions.SCT:
					if !m.scts {
						continue
					}
					// RFC 8446, Section 4.4.2.1 makes no mention of
					// signed_certificate_timestamp in CertificateRequest, but
					// "Extensions in the Certificate message from the client MUST
					// correspond to extensions in the CertificateRequest message
					// from the server." and it appears in the table in Section 4.2.
					b.AddUint16(extensionSCT)
					b.AddUint16(0) // empty extension_data
				case *extensions.CompressedCertificate:
					if len(m.supportedCompressionAlgorithmsCert) == 0 {
						continue
					}
					b.AddUint16(extensionCompressCertificate)
					b.AddUint16LengthPrefixed(func(exts *cryptobyte.Builder) {
						exts.AddUint8LengthPrefixed(func(exts *cryptobyte.Builder) {
							for _, algorithm := range m.supportedCompressionAlgorithmsCert {
								exts.AddUint16(uint16(algorithm))
							}
						})
					})
				case *extensions.SignatureAlgorithms:
					if len(m.supportedSignatureAlgorithms) == 0 {
						continue
					}
					b.AddUint16(extensionSignatureAlgorithms)
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
							for _, sigAlgo := range m.supportedSignatureAlgorithms {
								b.AddUint16(uint16(sigAlgo))
							}
						})
					})
				case *extensions.SignatureAlgorithmsCert:
					if len(m.supportedSignatureAlgorithmsCert) == 0 {
						continue
					}
					b.AddUint16(extensionSignatureAlgorithmsCert)
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
							for _, sigAlgo := range m.supportedSignatureAlgorithmsCert {
								b.AddUint16(uint16(sigAlgo))
							}
						})
					})
				case *extensions.DelegatedCredentials:
					if len(m.supportedSignatureAlgorithmsDC) == 0 {
						continue
					}
					b.AddUint16(extensionDelegatedCredentials)
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
							for _, sigAlgo := range m.supportedSignatureAlgorithmsDC {
								b.AddUint16(uint16(sigAlgo))
							}
						})
					})
				case *extensions.CertificateAuthorities:
					if len(m.certificateAuthorities) == 0 {
						continue
					}
					b.AddUint16(extensionCertificateAuthorities)
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
							for _, ca := range m.certificateAuthorities {
								b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
									b.AddBytes(ca)
								})
							}
						})
					})
				default:
					if !m.exts[i].Use(typeCertificateRequest, false) {
						continue
					}
					b.AddUint16(m.exts[i].ID())
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						m.exts[i].Marshal(typeCertificateRequest, false, b)
					})
				}
			}
		})
	})

	return b.Bytes()
}

func (m *certificateRequestMsgTLS13) unmarshal(data []byte) bool {
	*m = certificateRequestMsgTLS13{}
	s := cryptobyte.String(data)

	var context, exts cryptobyte.String
	if !s.Skip(4) || // message type and uint24 length field
		!s.ReadUint8LengthPrefixed(&context) || !context.Empty() ||
		!s.ReadUint16LengthPrefixed(&exts) ||
		!s.Empty() {
		return false
	}

	for !exts.Empty() {
		var extension uint16
		var extData cryptobyte.String
		if !exts.ReadUint16(&extension) ||
			!exts.ReadUint16LengthPrefixed(&extData) {
			return false
		}

		switch extension {
		case extensionStatusRequest:
			m.ocspStapling = true
			m.exts = append(m.exts, &extensions.StatusRequest{})
		case extensionSCT:
			m.scts = true
			m.exts = append(m.exts, &extensions.SCT{})
		case extensionCompressCertificate:
			var compressionList cryptobyte.String
			if !extData.ReadUint8LengthPrefixed(&compressionList) || compressionList.Empty() {
				return false
			}
			for !compressionList.Empty() {
				var compression uint16
				if !compressionList.ReadUint16(&compression) {
					return false
				}
				m.supportedCompressionAlgorithmsCert = append(m.supportedCompressionAlgorithmsCert, CertificateCompressionAlgorithm(compression))
			}
			m.exts = append(m.exts, &extensions.CompressedCertificate{})
		case extensionSignatureAlgorithms:
			var sigAndAlgs cryptobyte.String
			if !extData.ReadUint16LengthPrefixed(&sigAndAlgs) || sigAndAlgs.Empty() {
				return false
			}
			for !sigAndAlgs.Empty() {
				var sigAndAlg uint16
				if !sigAndAlgs.ReadUint16(&sigAndAlg) {
					return false
				}
				m.supportedSignatureAlgorithms = append(
					m.supportedSignatureAlgorithms, SignatureScheme(sigAndAlg))
			}
			m.exts = append(m.exts, &extensions.SignatureAlgorithms{})
		case extensionSignatureAlgorithmsCert:
			var sigAndAlgs cryptobyte.String
			if !extData.ReadUint16LengthPrefixed(&sigAndAlgs) || sigAndAlgs.Empty() {
				return false
			}
			for !sigAndAlgs.Empty() {
				var sigAndAlg uint16
				if !sigAndAlgs.ReadUint16(&sigAndAlg) {
					return false
				}
				m.supportedSignatureAlgorithmsCert = append(
					m.supportedSignatureAlgorithmsCert, SignatureScheme(sigAndAlg))
			}
			m.exts = append(m.exts, &extensions.SignatureAlgorithmsCert{})
		case extensionDelegatedCredentials:
			var sigAndAlgs cryptobyte.String
			if !extData.ReadUint16LengthPrefixed(&sigAndAlgs) || sigAndAlgs.Empty() {
				return false
			}
			for !sigAndAlgs.Empty() {
				var sigAndAlg uint16
				if !sigAndAlgs.ReadUint16(&sigAndAlg) {
					return false
				}
				m.supportedSignatureAlgorithmsDC = append(
					m.supportedSignatureAlgorithmsDC, SignatureScheme(sigAndAlg))
			}
			m.exts = append(m.exts, &extensions.DelegatedCredentials{})
		case extensionCertificateAuthorities:
			var auths cryptobyte.String
			if !extData.ReadUint16LengthPrefixed(&auths) || auths.Empty() {
				return false
			}
			for !auths.Empty() {
				var ca []byte
				if !readUint16LengthPrefixed(&auths, &ca) || len(ca) == 0 {
					return false
				}
				m.certificateAuthorities = append(m.certificateAuthorities, ca)
			}
			m.exts = append(m.exts, &extensions.CertificateAuthorities{})
		default:
			var ext Extension
			switch {
			case isGREASE(extension):
				ext = &extensions.GREASE{Type: typeCertificateRequest, Id: extension, Data: extData}
			default:
				ext = &extensions.Unknown{Id: extension, Data: extData}
			}
			m.exts = append(m.exts, ext)
			continue
		}

		if !extData.Empty() {
			return false
		}
	}

	return true
}

type certificateMsg struct {
	certificates [][]byte
}

func (m *certificateMsg) marshal() ([]byte, error) {
	var b cryptobyte.Builder
	b.AddUint8(typeCertificate)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
			for _, certificate := range m.certificates {
				b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddBytes(certificate)
				})
			}
		})
	})

	return b.Bytes()
}

func (m *certificateMsg) unmarshal(data []byte) bool {
	*m = certificateMsg{certificates: make([][]byte, 0)}
	s := cryptobyte.String(data)

	var certificates cryptobyte.String
	if !s.Skip(4) || // message type and uint24 length field
		!s.ReadUint24LengthPrefixed(&certificates) {
		return false
	}

	for !certificates.Empty() {
		var certificate []byte
		if !readUint24LengthPrefixed(&certificates, &certificate) {
			return false
		}
		m.certificates = append(m.certificates, certificate)
	}

	return true
}

type certificateMsgTLS13 struct {
	certificate         *Certificate
	ocspStapling        bool
	scts                bool
	delegatedCredential []byte

	certificateMsgTLS13Extra
}

func (m *certificateMsgTLS13) marshal() ([]byte, error) {
	m.normalize()

	if m.certificate == nil {
		m.certificate = new(Certificate)
	}

	var b cryptobyte.Builder
	b.AddUint8(typeCertificate)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8(0) // certificate_request_context

		b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
			for i, cert := range m.certificate.Certificate {
				b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddBytes(cert)
				})
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					if i > 0 {
						// This library only supports OCSP, SCT and Delegated Credentials for leaf certificates.
						// Delegated Credentials are only supported on the leaf/end-entity certificate.
						return
					}

					for i := range m.exts {
						switch m.exts[i].(type) {
						case *extensions.StatusRequest:
							if !m.ocspStapling {
								continue
							}

							if len(m.certificate.OCSPStaple) == 0 {
								continue
							}

							b.AddUint16(extensionStatusRequest)
							b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
								b.AddUint8(statusTypeOCSP)
								b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
									b.AddBytes(m.certificate.OCSPStaple)
								})
							})
						case *extensions.SCT:
							if !m.scts {
								continue
							}

							if len(m.certificate.SignedCertificateTimestamps) == 0 {
								continue
							}

							b.AddUint16(extensionSCT)
							b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
								b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
									for _, sct := range m.certificate.SignedCertificateTimestamps {
										b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
											b.AddBytes(sct)
										})
									}
								})
							})
						case *extensions.DelegatedCredentials:
							if len(m.delegatedCredential) == 0 {
								continue
							}

							b.AddUint16(extensionDelegatedCredentials)
							b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
								b.AddBytes(m.delegatedCredential)
							})
						default:
							if !m.exts[i].Use(typeCertificate, false) {
								continue
							}

							b.AddUint16(m.exts[i].ID())
							b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
								m.exts[i].Marshal(typeCertificate, false, b)
							})
						}
					}
				})
			}
		})
	})

	return b.Bytes()
}

func (m *certificateMsgTLS13) unmarshal(data []byte) bool {
	*m = certificateMsgTLS13{}
	s := cryptobyte.String(data)

	var context cryptobyte.String
	if !s.Skip(4) || // message type and uint24 length field
		!s.ReadUint8LengthPrefixed(&context) || !context.Empty() {
		return false
	}

	var certList cryptobyte.String
	if !s.ReadUint24LengthPrefixed(&certList) {
		return false
	}

	m.certificate = new(Certificate)
	for !certList.Empty() {
		var cert []byte
		var exts cryptobyte.String
		if !readUint24LengthPrefixed(&certList, &cert) ||
			!certList.ReadUint16LengthPrefixed(&exts) {
			return false
		}
		m.certificate.Certificate = append(m.certificate.Certificate, cert)
		for !exts.Empty() {
			var extension uint16
			var extData cryptobyte.String
			if !exts.ReadUint16(&extension) ||
				!exts.ReadUint16LengthPrefixed(&extData) {
				return false
			}
			if len(m.certificate.Certificate) > 1 {
				// This library only supports OCSP and SCT for leaf certificates.
				continue
			}

			switch extension {
			case extensionStatusRequest:
				var statusType uint8
				if !extData.ReadUint8(&statusType) || statusType != statusTypeOCSP ||
					!readUint24LengthPrefixed(&extData, &m.certificate.OCSPStaple) ||
					len(m.certificate.OCSPStaple) == 0 {
					return false
				}
				m.ocspStapling = true
				m.exts = append(m.exts, &extensions.StatusRequest{})
			case extensionSCT:
				var sctList cryptobyte.String
				if !extData.ReadUint16LengthPrefixed(&sctList) || sctList.Empty() {
					return false
				}
				for !sctList.Empty() {
					var sct []byte
					if !readUint16LengthPrefixed(&sctList, &sct) ||
						len(sct) == 0 {
						return false
					}
					m.certificate.SignedCertificateTimestamps = append(
						m.certificate.SignedCertificateTimestamps, sct)
				}
				m.scts = true
				m.exts = append(m.exts, &extensions.SCT{})
			case extensionDelegatedCredentials:
				if extData.Empty() || !extData.ReadBytes(&m.delegatedCredential, len(extData)) {
					return false
				}
				m.exts = append(m.exts, &extensions.DelegatedCredentials{})
			default:
				var ext Extension
				switch {
				case isGREASE(extension):
					ext = &extensions.GREASE{Type: typeCertificate, Id: extension, Data: extData}
				default:
					ext = &extensions.Unknown{Id: extension, Data: extData}
				}
				m.exts = append(m.exts, ext)
				continue
			}

			if !extData.Empty() {
				return false
			}
		}
	}
	return s.Empty()
}

type compressedCertificateMsg struct {
	algorithm                    CertificateCompressionAlgorithm
	uncompressedLength           uint32 // uint24
	compressedCertificateMessage []byte
}

func (m *compressedCertificateMsg) marshal() ([]byte, error) {
	var b cryptobyte.Builder
	b.AddUint8(typeCompressedCertificate)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(uint16(m.algorithm))
		b.AddUint24(m.uncompressedLength)
		b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddBytes(m.compressedCertificateMessage)
		})
	})

	return b.Bytes()
}

func (m *compressedCertificateMsg) unmarshal(data []byte) bool {
	*m = compressedCertificateMsg{}
	s := cryptobyte.String(data)

	if !s.Skip(4) || // message type and uint24 length field
		!s.ReadUint16((*uint16)(&m.algorithm)) ||
		!s.ReadUint24(&m.uncompressedLength) ||
		!readUint24LengthPrefixed(&s, &m.compressedCertificateMessage) ||
		!s.Empty() {
		return false
	}
	return true
}

type serverKeyExchangeMsg struct {
	body cryptobyte.String
}

func (m *serverKeyExchangeMsg) marshal() ([]byte, error) {
	var b cryptobyte.Builder
	b.AddUint8(typeServerKeyExchange)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddBytes(m.body)
	})

	return b.Bytes()
}

func (m *serverKeyExchangeMsg) unmarshal(data []byte) bool {
	*m = serverKeyExchangeMsg{}
	s := cryptobyte.String(data)

	if !s.Skip(1) { // message type
		return false
	}
	return s.ReadUint24LengthPrefixed(&m.body) && s.Empty()
}

type certificateStatusMsg struct {
	response []byte
}

func (m *certificateStatusMsg) marshal() ([]byte, error) {
	var b cryptobyte.Builder
	b.AddUint8(typeCertificateStatus)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8(statusTypeOCSP)
		b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddBytes(m.response)
		})
	})

	return b.Bytes()
}

func (m *certificateStatusMsg) unmarshal(data []byte) bool {
	s := cryptobyte.String(data)

	var statusType uint8
	if !s.Skip(4) || // message type and uint24 length field
		!s.ReadUint8(&statusType) || statusType != statusTypeOCSP ||
		!readUint24LengthPrefixed(&s, &m.response) ||
		len(m.response) == 0 || !s.Empty() {
		return false
	}
	return true
}

type serverHelloDoneMsg struct{}

func (m *serverHelloDoneMsg) marshal() ([]byte, error) {
	var b cryptobyte.Builder
	b.AddUint8(typeServerHelloDone)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {})

	return b.Bytes()
}

func (m *serverHelloDoneMsg) unmarshal(data []byte) bool {
	s := cryptobyte.String(data)

	if !s.Skip(4) { // message type and uint24 length field
		return false
	}
	return s.Empty()
}

type clientKeyExchangeMsg struct {
	body cryptobyte.String
}

func (m *clientKeyExchangeMsg) marshal() ([]byte, error) {
	var b cryptobyte.Builder
	b.AddUint8(typeClientKeyExchange)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddBytes(m.body)
	})

	return b.Bytes()
}

func (m *clientKeyExchangeMsg) unmarshal(data []byte) bool {
	s := cryptobyte.String(data)

	if !s.Skip(1) { // message type
		return false
	}
	return s.ReadUint24LengthPrefixed(&m.body) && s.Empty()
}

type finishedMsg struct {
	verifyData []byte
}

func (m *finishedMsg) marshal() ([]byte, error) {
	var b cryptobyte.Builder
	b.AddUint8(typeFinished)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddBytes(m.verifyData)
	})

	return b.Bytes()
}

func (m *finishedMsg) unmarshal(data []byte) bool {
	s := cryptobyte.String(data)
	return s.Skip(1) &&
		readUint24LengthPrefixed(&s, &m.verifyData) &&
		s.Empty()
}

type certificateRequestMsg struct {
	// hasSignatureAlgorithm indicates whether this message includes a list of
	// supported signature algorithms. This change was introduced with TLS 1.2.
	hasSignatureAlgorithm bool

	certificateTypes             []byte
	supportedSignatureAlgorithms []SignatureScheme
	certificateAuthorities       [][]byte
}

func (m *certificateRequestMsg) marshal() ([]byte, error) {
	// See RFC 4346, Section 7.4.4.
	var b cryptobyte.Builder
	b.AddUint8(typeCertificateRequest)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddBytes(m.certificateTypes)
		})

		if m.hasSignatureAlgorithm {
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				for _, sigAlgo := range m.supportedSignatureAlgorithms {
					b.AddUint16(uint16(sigAlgo))
				}
			})
		}

		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			for _, ca := range m.certificateAuthorities {
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddBytes(ca)
				})
			}
		})
	})

	return b.Bytes()
}

func (m *certificateRequestMsg) unmarshal(data []byte) bool {
	s := cryptobyte.String(data)

	if !s.Skip(4) { // message type and uint24 length field
		return false
	}

	if !readUint8LengthPrefixed(&s, &m.certificateTypes) {
		return false
	}

	if m.hasSignatureAlgorithm {
		var sigAlgoList cryptobyte.String
		if !s.ReadUint16LengthPrefixed(&sigAlgoList) || sigAlgoList.Empty() {
			return false
		}

		for !sigAlgoList.Empty() {
			var sigAlgo uint16
			if !sigAlgoList.ReadUint16(&sigAlgo) {
				return false
			}
			m.supportedSignatureAlgorithms = append(m.supportedSignatureAlgorithms, SignatureScheme(sigAlgo))
		}
	}

	var caList cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&caList) {
		return false
	}

	m.certificateAuthorities = nil
	for !caList.Empty() {
		var ca []byte
		if !readUint16LengthPrefixed(&caList, &ca) {
			return false
		}
		m.certificateAuthorities = append(m.certificateAuthorities, ca)
	}
	return s.Empty()
}

type certificateVerifyMsg struct {
	hasSignatureAlgorithm bool // format change introduced in TLS 1.2
	signatureAlgorithm    SignatureScheme
	signature             []byte
}

func (m *certificateVerifyMsg) marshal() ([]byte, error) {
	var b cryptobyte.Builder
	b.AddUint8(typeCertificateVerify)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		if m.hasSignatureAlgorithm {
			b.AddUint16(uint16(m.signatureAlgorithm))
		}
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddBytes(m.signature)
		})
	})

	return b.Bytes()
}

func (m *certificateVerifyMsg) unmarshal(data []byte) bool {
	s := cryptobyte.String(data)

	if !s.Skip(4) { // message type and uint24 length field
		return false
	}
	if m.hasSignatureAlgorithm {
		if !s.ReadUint16((*uint16)(&m.signatureAlgorithm)) {
			return false
		}
	}
	return readUint16LengthPrefixed(&s, &m.signature) && s.Empty()
}

type newSessionTicketMsg struct {
	lifetime uint32
	ticket   []byte
}

func (m *newSessionTicketMsg) marshal() ([]byte, error) {
	// See RFC 5077, Section 3.3.
	var b cryptobyte.Builder
	b.AddUint8(typeNewSessionTicket)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint32(m.lifetime)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddBytes(m.ticket)
		})
	})

	return b.Bytes()
}

func (m *newSessionTicketMsg) unmarshal(data []byte) bool {
	s := cryptobyte.String(data)

	if !s.Skip(4) { // message type and uint24 length field
		return false
	}

	if !s.ReadUint32(&m.lifetime) {
		return false
	}
	return readUint16LengthPrefixed(&s, &m.ticket) && s.Empty()
}

type helloRequestMsg struct{}

func (*helloRequestMsg) marshal() ([]byte, error) {
	var b cryptobyte.Builder
	b.AddUint8(typeHelloRequest)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {})

	return b.Bytes()
}

func (*helloRequestMsg) unmarshal(data []byte) bool {
	s := cryptobyte.String(data)

	if !s.Skip(4) { // message type and uint24 length field
		return false
	}
	return s.Empty()
}

type transcriptHash interface {
	Write([]byte) (int, error)
}

// transcriptMsg is a helper used to hash messages which are not hashed when
// they are read from, or written to, the wire. This is typically the case for
// messages which are either not sent, or need to be hashed out of order from
// when they are read/written.
//
// For most messages, the message is marshalled using their marshal method,
// since their wire representation is idempotent. For clientHelloMsg and
// serverHelloMsg, we store the original wire representation of the message and
// use that for hashing, since unmarshal/marshal are not idempotent due to
// extension ordering and other malleable fields, which may cause differences
// between what was received and what we marshal.
func transcriptMsg(msg handshakeMessage, h transcriptHash) error {
	if msgWithOrig, ok := msg.(handshakeMessageWithOriginalBytes); ok {
		if orig := msgWithOrig.originalBytes(); orig != nil {
			h.Write(msgWithOrig.originalBytes())
			return nil
		}
	}

	data, err := msg.marshal()
	if err != nil {
		return err
	}
	h.Write(data)
	return nil
}
