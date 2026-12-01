// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package extensions

import "golang.org/x/crypto/cryptobyte"

var _ Extension = (*Unknown)(nil)

type Unknown struct {
	Id   uint16
	Data cryptobyte.String
}

func (extension *Unknown) ID() uint16 {
	return extension.Id
}

func (*Unknown) Initialize(conn Conn) {}

func (*Unknown) Use(messageType uint8, isInnerHello bool) bool {
	return false
}

func (extension *Unknown) Marshal(messageType uint8, isInnerHello bool, b *cryptobyte.Builder) {
	panic("tls: Extensions includes an Unknown extension")
}

func (extension *Unknown) Len(messageType uint8, isInnerHello bool) int {
	panic("tls: Extensions includes an Unknown extension")
}

func (extension *Unknown) Unmarshal(_ uint8, extData cryptobyte.String) (bool, error) {
	panic("tls: internal error: Unmarshal should not be called on an Unknown extension")
}

func (extension *Unknown) Clone() Extension {
	panic("tls: internal error: Clone should not be called on an Unknown extension")
}
