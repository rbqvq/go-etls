// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package extensions

import (
	"golang.org/x/crypto/cryptobyte"
)

var _ Extension = (*GREASE)(nil)

type GREASE struct {
	// Type is the message type for which this GREASE extension is used.
	//
	// It is used to ensure that the extension is only sent in the appropriate
	// handshake message.
	//
	// It only available for server-side GREASE extensions.
	// For client-side GREASE, extensions are always sent in ClientHello messages.
	Type uint8

	Id   uint16
	Data []byte
}

func (extension *GREASE) ExtensionId() uint16 {
	return extension.Id
}

func (*GREASE) NegotiatedVersion(vers uint16) {}

func (extension *GREASE) Negotiate(messageType uint8, echInner bool) bool {
	switch messageType {
	case typeClientHello:
		// RFC 8701, Section 3.1
		return true
	case typeCertificateRequest, typeNewSessionTicket:
		// RFC 8701, Section 3.2
		return extension.Type == messageType
	default:
		return false
	}
}
func (extension *GREASE) Marshal(messageType uint8, echInner bool, b *cryptobyte.Builder) {
	switch messageType {
	case typeClientHello:
		// RFC 8701, Section 3.1
		b.AddBytes(extension.Data)
	case typeCertificateRequest, typeNewSessionTicket:
		// RFC 8701, Section 3.2
		if extension.Type != messageType {
			return
		}
		b.AddBytes(extension.Data)
	}
}

func (extension *GREASE) Len(messageType uint8, echInner bool) int {
	switch messageType {
	case typeClientHello:
		// RFC 8701, Section 3.1
		return len(extension.Data)
	case typeCertificateRequest, typeNewSessionTicket:
		// RFC 8701, Section 3.2
		if extension.Type != messageType {
			return 0
		}
		return len(extension.Data)
	default:
		return 0
	}
}

func (extension *GREASE) Unmarshal(messageType uint8, echAccepted bool, b cryptobyte.String, _ *State) (bool, error) {
	switch messageType {
	case typeClientHello:
		// RFC 8701, Section 3.1
		return b.ReadBytes(&extension.Data, len(b)), nil
	case typeCertificateRequest, typeNewSessionTicket:
		// RFC 8701, Section 3.2
		extension.Type = messageType
		return b.ReadBytes(&extension.Data, len(b)), nil
	default:
		// Don't fail on incompatible message types for compatibility.
		return true, nil
	}
}

func (extension *GREASE) Clone() Extension {
	return &GREASE{
		Type: extension.Type,
		Id:   extension.Id,
		Data: extension.Data,
	}
}
