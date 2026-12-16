// Copyright 2025 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package extensions

import (
	"gitlab.com/go-extension/tls/constants"
	"golang.org/x/crypto/cryptobyte"
)

var _ Extension = (*Padding)(nil)

type Padding struct {
	Present bool
	Length  uint16
}

func (*Padding) ID() uint16 {
	return constants.ExtensionPadding
}

func (*Padding) Initialize(conn Conn) {}

func (extension *Padding) Use(messageType uint8, isInnerHello bool) bool {
	switch messageType {
	case constants.TypeClientHello:
		// RFC 7685, Section 3
		return extension.Present
	default:
		return false
	}
}

func (extension *Padding) Marshal(messageType uint8, isInnerHello bool, b *cryptobyte.Builder) {
	switch messageType {
	case constants.TypeClientHello:
		// RFC 7685, Section 3
		b.AddBytes(make([]byte, extension.Length))
	}
}

func (extension *Padding) Len(messageType uint8, isInnerHello bool) int {
	switch messageType {
	case constants.TypeClientHello:
		// RFC 7685, Section 3
		return int(extension.Length)
	default:
		return 0
	}
}

func (extension *Padding) Unmarshal(messageType uint8, extData cryptobyte.String) (bool, error) {
	switch messageType {
	case constants.TypeClientHello:
		// RFC 7685, Section 3
		n := len(extData)
		extension.Present = true
		extension.Length = uint16(n)
		return extData.Skip(n), nil
	default:
		return false, nil
	}
}

func (extension *Padding) Clone() Extension {
	return &Padding{
		Present: extension.Present,
		Length:  extension.Length,
	}
}
