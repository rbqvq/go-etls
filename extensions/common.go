// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package extensions

import "golang.org/x/crypto/cryptobyte"

// ConnectionState provides a snapshot of the current connection state.
type ConnectionState struct {
	// MinVersion is the minimum TLS version used when constructing a ClientHello.
	// It is zero on the server side.
	MinVersion uint16

	// MaxVersion is the maximum TLS version used when constructing a ClientHello.
	// It is zero on the server side.
	MaxVersion uint16

	// Version is the TLS version used by the connection (e.g. VersionTLS12).
	Version uint16

	// DidResume is true if this connection was successfully resumed from a
	// previous session with a session ticket or similar mechanism.
	DidResume bool

	// CipherSuite is the cipher suite negotiated for the connection (e.g.
	// TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS_AES_128_GCM_SHA256).
	CipherSuite uint16

	// SelectedGroup is the key exchange mechanism used for the connection.
	// If a legacy RSA key exchange is used, this value is zero.
	SelectedGroup uint16

	// NegotiatedProtocol is the application protocol negotiated with ALPN.
	NegotiatedProtocol string

	// ClientProtocolSetting is the application protocol negotiated with ALPS.
	ClientProtocolSetting []byte

	// ServerProtocolSetting is the application protocol negotiated with ALPS.
	ServerProtocolSetting []byte

	// ServerName is the value of the Server Name Indication extension sent by
	// the client. It's available both on the server and on the client side.
	ServerName string

	// VerifiedDC indicates that the Delegated Credential sent by the peer (if advertised
	// and correctly processed), which has been verified against the leaf certificate,
	// has been used.
	VerifiedDC bool

	// ECHGenerated indicates whether GREASE ECH was offered by us.
	//
	// When true, the Conn is a restricted one that drops Set calls, and
	// ConnectionState fills only MinVersion and MaxVersion.
	//
	// It is only filled on the client side.
	ECHGenerated bool

	// ECHOffered indicates if Encrypted Client Hello was offered by us.
	//
	// If GREASE ECH is used, this will be false.
	//
	// It is only filled on the client side.
	ECHOffered bool

	// ECHAccepted indicates if Encrypted Client Hello was offered by the client
	// and accepted by the server.
	ECHAccepted bool

	// EarlyDataAccepted indicates if Early Data was offered by the client
	// and accepted by the server.
	EarlyDataAccepted bool

	// HelloRetryRequest indicates whether we sent a HelloRetryRequest if we
	// are a server, or if we received a HelloRetryRequest if we are a client.
	HelloRetryRequest bool
}

// ECHRejected reports whether ECH was offered by us but not accepted by the server.
// It is only meaningful on the client side.
func (s *ConnectionState) ECHRejected() bool {
	return s.ECHOffered && !s.ECHAccepted
}

// Conn provides per-connection handshake state and extension state storage
// without introducing a dependency on the tls package.
type Conn interface {
	// ConnectionState returns a snapshot of the current connection state.
	ConnectionState() ConnectionState

	// Set stores a value in the connection state storage under key.
	//
	// It is not safe to call concurrently. Values set here will be exposed
	// through [*tls.Conn.ConnectionState].
	Set(key any, value any)
}

// Extension defines a pluggable TLS extension implementation.
type Extension interface {
	// ID returns the TLS extension type identifier.
	ID() uint16

	// Initialize binds the extension instance to a single connection.
	//
	// When called again during TLS 1.2 renegotiation, implementations can
	// snapshot the prior ConnectionState before updating to the new connection
	// to enforce downgrade protection, and reset per-handshake state as needed.
	Initialize(conn Conn)

	// Use reports whether this extension should be used for the given handshake
	// messageType and inner-ClientHello flag (isInnerHello).
	//
	// When this returns true, Len and Marshal will be called to encode the
	// extension.
	//
	// isInnerHello is true if the extension is used in the ECH InnerHello and
	// was not compressed from the Outer. Otherwise it is false.
	Use(messageType uint8, isInnerHello bool) bool

	// Len returns the encoded byte length of the extension payload (excluding
	// the 2-byte extension ID and 2-byte length header) for messageType and
	// isInnerHello.
	//
	// The returned length is used for padding and framing calculations and must
	// match the number of bytes written by Marshal.
	//
	// isInnerHello is true if the extension is used in the ECH InnerHello and
	// was not compressed from the Outer. Otherwise it is false.
	Len(messageType uint8, isInnerHello bool) int

	// Marshal writes the extension payload into b for messageType and
	// isInnerHello. The bytes written must match Len.
	//
	// During HelloRetryRequest flows, HRR state must be recorded before Marshal
	// runs, and a second call for the same messageType must not be treated as
	// an HRR round.
	//
	// If ConnectionState().ECHRejected() is true, Marshal must write a
	// non-sensitive extension payload.
	//
	// isInnerHello is true if the extension is used in the ECH InnerHello and
	// was not compressed from the Outer. Otherwise it is false.
	Marshal(messageType uint8, isInnerHello bool, b *cryptobyte.Builder)

	// Unmarshal decodes extData for messageType.
	//
	// Across HelloRetryRequest transitions (such as CH -> HRR -> SH -> CH -> SH),
	// HRR state should be marked before Unmarshal runs, and a second call for
	// the same messageType must not be treated as HRR. Implementations should
	// update state idempotently rather than appending duplicate entries.
	//
	// If false, handshake will abort with alertDecodeError.
	// If non-nil error, handshake will abort with alertIllegalParameter.
	Unmarshal(messageType uint8, extData cryptobyte.String) (bool, error)

	// Clone returns a copy of the extension safe for concurrent use across
	// TLS connections, isolating mutable state from the source instance.
	Clone() Extension
}
