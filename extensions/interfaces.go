// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package extensions

import "golang.org/x/crypto/cryptobyte"

type Extension interface {
	// TLS extension id
	ExtensionId() uint16
	// It will be called after protocol negotiation
	NegotiatedVersion(vers uint16)
	// Return true if this extension needs to be negotiated.
	// It will call the Marshal function to generate the message.
	Negotiate(messageType uint8, echInner bool) bool

	Len(messageType uint8, echInner bool) int
	Marshal(messageType uint8, echInner bool, b *cryptobyte.Builder)
	// This may be called multiple times when the client receives a ServerHello.
	// both when the message is received and when the ECH is confirmed to have been accepted by the server.
	// Please also consider the HelloRetryRequest.
	Unmarshal(messageType uint8, echAccepted bool, b cryptobyte.String, state *State) (bool, error)

	// Clone returns a shallow clone of extension. It is safe to clone an
	// extension that is being used concurrently by a TLS client or server.
	Clone() Extension
}
