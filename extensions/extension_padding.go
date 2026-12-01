// Copyright 2025 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package extensions

import "golang.org/x/crypto/cryptobyte"

var _ Extension = (*Padding)(nil)

type Padding struct {
	Length uint16
}

func (*Padding) ExtensionId() uint16 {
	return extensionPadding
}

func (*Padding) NegotiatedVersion(vers uint16) {}

func (*Padding) Negotiate(messageType uint8, echInner bool) bool {
	switch messageType {
	case typeClientHello:
		// RFC 7685, Section 3
		return true
	default:
		return false
	}
}

func (extension *Padding) Marshal(messageType uint8, echInner bool, b *cryptobyte.Builder) {
	switch messageType {
	case typeClientHello:
		// RFC 7685, Section 3
		b.AddBytes(make([]byte, extension.Length))
	}
}

func (extension *Padding) Len(messageType uint8, echInner bool) int {
	switch messageType {
	case typeClientHello:
		// RFC 7685, Section 3
		return int(extension.Length)
	default:
		return 0
	}
}

func (extension *Padding) Unmarshal(messageType uint8, echAccepted bool, b cryptobyte.String, _ *State) (bool, error) {
	switch messageType {
	case typeClientHello:
		// RFC 7685, Section 3
		n := len(b)
		extension.Length = uint16(n)
		return b.Skip(n), nil
	default:
		return false, nil
	}
}

func (extension *Padding) Clone() Extension {
	return &Padding{
		Length: extension.Length,
	}
}
