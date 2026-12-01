// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"strconv"

	"gitlab.com/go-extension/tls/constants"
)

// An AlertError is a TLS alert.
//
// When using a QUIC transport, QUICConn methods will return an error
// which wraps AlertError rather than sending a TLS alert.
type AlertError uint8

var _ error = AlertError(0)

func (e AlertError) Error() string {
	return alert(e).String()
}

type alert uint8

const (
	// alert level
	alertLevelWarning = 1
	alertLevelError   = 2
)

const (
	alertCloseNotify                  = alert(constants.AlertCloseNotify)
	alertUnexpectedMessage            = alert(constants.AlertUnexpectedMessage)
	alertBadRecordMAC                 = alert(constants.AlertBadRecordMAC)
	alertDecryptionFailed             = alert(constants.AlertDecryptionFailed)
	alertRecordOverflow               = alert(constants.AlertRecordOverflow)
	alertDecompressionFailure         = alert(constants.AlertDecompressionFailure)
	alertHandshakeFailure             = alert(constants.AlertHandshakeFailure)
	alertBadCertificate               = alert(constants.AlertBadCertificate)
	alertUnsupportedCertificate       = alert(constants.AlertUnsupportedCertificate)
	alertCertificateRevoked           = alert(constants.AlertCertificateRevoked)
	alertCertificateExpired           = alert(constants.AlertCertificateExpired)
	alertCertificateUnknown           = alert(constants.AlertCertificateUnknown)
	alertIllegalParameter             = alert(constants.AlertIllegalParameter)
	alertUnknownCA                    = alert(constants.AlertUnknownCA)
	alertAccessDenied                 = alert(constants.AlertAccessDenied)
	alertDecodeError                  = alert(constants.AlertDecodeError)
	alertDecryptError                 = alert(constants.AlertDecryptError)
	alertExportRestriction            = alert(constants.AlertExportRestriction)
	alertProtocolVersion              = alert(constants.AlertProtocolVersion)
	alertInsufficientSecurity         = alert(constants.AlertInsufficientSecurity)
	alertInternalError                = alert(constants.AlertInternalError)
	alertInappropriateFallback        = alert(constants.AlertInappropriateFallback)
	alertUserCanceled                 = alert(constants.AlertUserCanceled)
	alertNoRenegotiation              = alert(constants.AlertNoRenegotiation)
	alertMissingExtension             = alert(constants.AlertMissingExtension)
	alertUnsupportedExtension         = alert(constants.AlertUnsupportedExtension)
	alertCertificateUnobtainable      = alert(constants.AlertCertificateUnobtainable)
	alertUnrecognizedName             = alert(constants.AlertUnrecognizedName)
	alertBadCertificateStatusResponse = alert(constants.AlertBadCertificateStatusResponse)
	alertBadCertificateHashValue      = alert(constants.AlertBadCertificateHashValue)
	alertUnknownPSKIdentity           = alert(constants.AlertUnknownPSKIdentity)
	alertCertificateRequired          = alert(constants.AlertCertificateRequired)
	alertNoApplicationProtocol        = alert(constants.AlertNoApplicationProtocol)
	alertECHRequired                  = alert(constants.AlertECHRequired)
)

var alertText = map[alert]string{
	alertCloseNotify:                  "close notify",
	alertUnexpectedMessage:            "unexpected message",
	alertBadRecordMAC:                 "bad record MAC",
	alertDecryptionFailed:             "decryption failed",
	alertRecordOverflow:               "record overflow",
	alertDecompressionFailure:         "decompression failure",
	alertHandshakeFailure:             "handshake failure",
	alertBadCertificate:               "bad certificate",
	alertUnsupportedCertificate:       "unsupported certificate",
	alertCertificateRevoked:           "revoked certificate",
	alertCertificateExpired:           "expired certificate",
	alertCertificateUnknown:           "unknown certificate",
	alertIllegalParameter:             "illegal parameter",
	alertUnknownCA:                    "unknown certificate authority",
	alertAccessDenied:                 "access denied",
	alertDecodeError:                  "error decoding message",
	alertDecryptError:                 "error decrypting message",
	alertExportRestriction:            "export restriction",
	alertProtocolVersion:              "protocol version not supported",
	alertInsufficientSecurity:         "insufficient security level",
	alertInternalError:                "internal error",
	alertInappropriateFallback:        "inappropriate fallback",
	alertUserCanceled:                 "user canceled",
	alertNoRenegotiation:              "no renegotiation",
	alertMissingExtension:             "missing extension",
	alertUnsupportedExtension:         "unsupported extension",
	alertCertificateUnobtainable:      "certificate unobtainable",
	alertUnrecognizedName:             "unrecognized name",
	alertBadCertificateStatusResponse: "bad certificate status response",
	alertBadCertificateHashValue:      "bad certificate hash value",
	alertUnknownPSKIdentity:           "unknown PSK identity",
	alertCertificateRequired:          "certificate required",
	alertNoApplicationProtocol:        "no application protocol",
	alertECHRequired:                  "encrypted client hello required",
}

func (e alert) String() string {
	s, ok := alertText[e]
	if ok {
		return "tls: " + s
	}
	return "tls: alert(" + strconv.Itoa(int(e)) + ")"
}

func (e alert) Error() string {
	return e.String()
}
