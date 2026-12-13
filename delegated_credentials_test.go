// Copyright 2025 The Go Authors and Cloudflare, Inc. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"fmt"
	"slices"
	"testing"
	"time"
)

// These test keys were generated with the following program, available in the
// gitlab.com/go-extension/tls directory:
//
// go run generate_cert.go -ecdsa-curve P256 -host 127.0.0.1 -allowDC
const delegatorCertP256PEM = `-----BEGIN CERTIFICATE-----
MIIBeDCCAR+gAwIBAgIQJp1VxA0yN4jQG7w6nrCbBzAKBggqhkjOPQQDAjASMRAw
DgYDVQQKEwdBY21lIENvMB4XDTI2MTIwNDIyMTAzMFoXDTI3MTIwNDIyMTAzMFow
EjEQMA4GA1UEChMHQWNtZSBDbzBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABN4C
Lt+ZuwkrwpocwTzRQOzPmS/7Z5CiZDikju0SKTCEHj3WH5KqmWT6LBaRkuBXDUfC
Uz4VLwOTB/v2C4Pce4+jVzBVMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggr
BgEFBQcDATAMBgNVHRMBAf8EAjAAMA8GA1UdEQQIMAaHBH8AAAEwDwYJKwYBBAGC
2kssBAIFADAKBggqhkjOPQQDAgNHADBEAiASDSnvUjYrCzzpDzrxEEFMRIlI48q5
Oz462LY74sxN/wIgODvWeQCM0VKfqlmN/Ky3I0PO9SEMJTLLIheevOmNPrQ=
-----END CERTIFICATE-----
`

var delegatorKeyP256PEM = testingKey(`-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgAuR/CtTaz6fREkbt
an9/vyizEfFGzypOoxSvjfCq8bChRANCAATeAi7fmbsJK8KaHME80UDsz5kv+2eQ
omQ4pI7tEikwhB491h+Sqplk+iwWkZLgVw1HwlM+FS8Dkwf79guD3HuP
-----END PRIVATE KEY-----
`)

// go run generate_cert.go -ecdsa-curve P384 -host 127.0.0.1 -allowDC
const delegatorCertP384PEM = `-----BEGIN CERTIFICATE-----
MIIBuDCCAT2gAwIBAgIRAKaZy+CG+A/z7YMXdfxA3powCgYIKoZIzj0EAwMwEjEQ
MA4GA1UEChMHQWNtZSBDbzAeFw0yNjEyMDQyMjA5MjlaFw0yNzEyMDQyMjA5Mjla
MBIxEDAOBgNVBAoTB0FjbWUgQ28wdjAQBgcqhkjOPQIBBgUrgQQAIgNiAATPY/pb
RaD9X7bs8lK+dgXQueqDbNZwRq5bdMbpd8NV/yi9fiuwZhQIRtcPVRJ3Tf05p0QE
I4V5JCksM7fS5coKCOyTTJdENpHWqnlCRrGhWbQyuWr8+eoyCrGIN5ZsAiijVzBV
MA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAMBgNVHRMBAf8E
AjAAMA8GA1UdEQQIMAaHBH8AAAEwDwYJKwYBBAGC2kssBAIFADAKBggqhkjOPQQD
AwNpADBmAjEAyHJTKc8Y4XRFfJ3JhkPeZWZeEIvmMyZjs4Q9JlA2VXq3WYMhxT7t
ieb3Q7kBPgvTAjEAoIxeKSRwkR/0rtx8RZelMSbXQM2kbLHmZWjLD2UEtrFOisVg
60tznvila8kaFayB
-----END CERTIFICATE-----
`

var delegatorKeyP384PEM = testingKey(`-----BEGIN TESTING KEY-----
MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDDiAELXnGpLhZGOgKjo
WRRhpyvrjmGDj6Nhq0c6zmplSfmAVm2ZDDY3Uq5Pj2hzfaihZANiAATPY/pbRaD9
X7bs8lK+dgXQueqDbNZwRq5bdMbpd8NV/yi9fiuwZhQIRtcPVRJ3Tf05p0QEI4V5
JCksM7fS5coKCOyTTJdENpHWqnlCRrGhWbQyuWr8+eoyCrGIN5ZsAig=
-----END TESTING KEY-----
`)

// go run generate_cert.go -ecdsa-curve P521 -host 127.0.0.1 -allowDC
const delegatorCertP521PEM = `-----BEGIN CERTIFICATE-----
MIICATCCAWKgAwIBAgIQAwSMOr0AguZj+VKQbw76SDAKBggqhkjOPQQDBDASMRAw
DgYDVQQKEwdBY21lIENvMB4XDTI2MTIwNDIyMDg1OFoXDTI3MTIwNDIyMDg1OFow
EjEQMA4GA1UEChMHQWNtZSBDbzCBmzAQBgcqhkjOPQIBBgUrgQQAIwOBhgAEAbIR
8TcR0rGtB0GuTYwpGwA8fymbBMp9c4Xl1SErKP5E9MBGKVt0+N2KpiIfDdCStMKt
LOFCnk/M/UIXrWPnmqKeAGI8ONvq8/n6Uw40NPw5t93BE8On9ShAsI0QEXf+eAr7
6K7v0tVrD8GO+nwOQu9PYl6Err7NDdow4yghrL8SfYBMo1cwVTAOBgNVHQ8BAf8E
BAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEwDAYDVR0TAQH/BAIwADAPBgNVHREE
CDAGhwR/AAABMA8GCSsGAQQBgtpLLAQCBQAwCgYIKoZIzj0EAwQDgYwAMIGIAkIB
BZHijSRVsgshoPPnLSn+4y1sABlZ7rp+Mx+H8JAsjS+f8G1XvUESynRz9cMyO1Jy
Q9bRbKhJ0NDGclNe3SpM5TgCQgC1/JQ39QMO0cah4zE7RUrKg5QxDmaZD+6SP3tR
MXH+gylkSAJg3+y4MO5Annaq/WRqljwZRACGEONZNralHOj2AA==
-----END CERTIFICATE-----
`

var delegatorKeyP521PEM = testingKey(`-----BEGIN TESTING KEY-----
MIHuAgEAMBAGByqGSM49AgEGBSuBBAAjBIHWMIHTAgEBBEIAUCEUlFH+pvRA4cbI
NbQGd4rk4FihTSpKWSt1hihClHpOLiMelXgm5T38Zimd2z+i16XVhmsFWsCPIDvN
SX1Ad32hgYkDgYYABAGyEfE3EdKxrQdBrk2MKRsAPH8pmwTKfXOF5dUhKyj+RPTA
RilbdPjdiqYiHw3QkrTCrSzhQp5PzP1CF61j55qingBiPDjb6vP5+lMONDT8Obfd
wRPDp/UoQLCNEBF3/ngK++iu79LVaw/Bjvp8DkLvT2JehK6+zQ3aMOMoIay/En2A
TA==
-----END TESTING KEY-----
`)

// go run generate_cert.go -ed25519 -host 127.0.0.1 -allowDC
const delegatorCertEd25519PEM = `-----BEGIN CERTIFICATE-----
MIIBOTCB7KADAgECAhEA771WYIG5+h41kvVreDY3QjAFBgMrZXAwEjEQMA4GA1UE
ChMHQWNtZSBDbzAeFw0yNjEyMDQyMjA4MjVaFw0yNzEyMDQyMjA4MjVaMBIxEDAO
BgNVBAoTB0FjbWUgQ28wKjAFBgMrZXADIQBEjTN3hnycFrfWYiFjL9RbChRhZAua
RJ22xDxIe5xwc6NXMFUwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUF
BwMBMAwGA1UdEwEB/wQCMAAwDwYDVR0RBAgwBocEfwAAATAPBgkrBgEEAYLaSywE
AgUAMAUGAytlcANBAGlyU4mV7XWFPlzqkhyPRckluy9jrf9DHKaUC17BUbopQiiu
2ASQ9H19oNVrLPMQ6VsLtVIVqe4+V5DIgqJregw=
-----END CERTIFICATE-----
`

var delegatorKeyEd25519PEM = testingKey(`-----BEGIN TESTING KEY-----
MC4CAQAwBQYDK2VwBCIEIEiOfESECFkrBL/gBCiGHivYNgcWGe13qHBpYE/aviMl
-----END TESTING KEY-----

`)

// go run generate_cert.go -mldsa -host 127.0.0.1 -allowDC
const delegatorCertMLDSA44PEM = `-----BEGIN CERTIFICATE-----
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
-----END CERTIFICATE-----
`

var delegatorKeyMLDSA44PEM = testingKey(`-----BEGIN TESTING KEY-----
MDQCAQAwCwYJYIZIAWUDBAMRBCKAIGS+lraB8G57u07xd2don1T/YCOC0w2xheBg
f37IT7IR
-----END TESTING KEY-----
`)

const nonDelegatorCertPEM = `-----BEGIN CERTIFICATE-----
MIIBaTCCAQ+gAwIBAgIRAIUCP8HBUd4j1P7tkHL6FpEwCgYIKoZIzj0EAwIwEjEQ
MA4GA1UEChMHQWNtZSBDbzAeFw0yNjEyMDQyMjEyMDlaFw0yNzEyMDQyMjEyMDla
MBIxEDAOBgNVBAoTB0FjbWUgQ28wWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATT
ZaW6ciP1EDBR/IfT9gknC3LzVucu90sbAcSnD/CqaZj6TgfvV4dcjBayBweUPnga
IK5xLJIAmA+JSPaxcwwpo0YwRDAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYI
KwYBBQUHAwEwDAYDVR0TAQH/BAIwADAPBgNVHREECDAGhwR/AAABMAoGCCqGSM49
BAMCA0gAMEUCICRdKpdp2cwJ/4w5tc5yUnr4gpcDi25USF0guUBajJQ7AiEAksrj
wHDwjte4AsgsRDUAxv3cyIFD40Y1qHxLqNTk1Yo=
-----END CERTIFICATE-----
`

var nonDelegatorKeyPEM = testingKey(`-----BEGIN TESTING KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgydb760RlbLiTwCS+
xJpFAN3cYr5zyqXXlEai2F5BPI6hRANCAATTZaW6ciP1EDBR/IfT9gknC3LzVucu
90sbAcSnD/CqaZj6TgfvV4dcjBayBweUPngaIK5xLJIAmA+JSPaxcwwp
-----END TESTING KEY-----
`)

var (
	dcTestConfig            *Config
	dcTestCerts             map[string]*Certificate
	serverDC                []DelegatedCredential
	clientDC                []DelegatedCredential
	dcNow                   time.Time
	dcTestDCSignatureScheme = []SignatureScheme{
		ECDSAWithP256AndSHA256,
		Ed25519,
		ECDSAWithP384AndSHA384,
		ECDSAWithP521AndSHA512,
		MLDSA44,
	}
)

func init() {
	dcTestConfig = &Config{
		Defaults: Defaults{
			AllSupportedExtensions: true,
		},
		Time: func() time.Time {
			return dcNow
		},
		Rand:         zeroSource{},
		Certificates: nil,
		MinVersion:   VersionTLS10,
		MaxVersion:   VersionTLS13,
	}
}

func initDCTest() {
	// Use a static time for testing at which time the test certificates are
	// valid.
	dcNow = time.Date(2026, time.December, 6, 11, 0, 0, 114514, time.UTC)

	// The certificates of the server.
	dcTestCerts = make(map[string]*Certificate)
	var err error

	// The delegation P256 certificate.
	dcCertP256 := new(Certificate)
	*dcCertP256, err = X509KeyPair([]byte(delegatorCertP256PEM), []byte(delegatorKeyP256PEM))
	if err != nil {
		panic(err)
	}

	dcCertP256.Leaf, err = x509.ParseCertificate(dcCertP256.Certificate[0])
	if err != nil {
		panic(err)
	}
	dcTestCerts["dcP256"] = dcCertP256

	// The delegation P384 certificate.
	dcCertP384 := new(Certificate)
	*dcCertP384, err = X509KeyPair([]byte(delegatorCertP384PEM), []byte(delegatorKeyP384PEM))
	if err != nil {
		panic(err)
	}

	dcCertP384.Leaf, err = x509.ParseCertificate(dcCertP384.Certificate[0])
	if err != nil {
		panic(err)
	}
	dcTestCerts["dcP384"] = dcCertP384

	// The delegation P521 certificate.
	dcCertP521 := new(Certificate)
	*dcCertP521, err = X509KeyPair([]byte(delegatorCertP521PEM), []byte(delegatorKeyP521PEM))
	if err != nil {
		panic(err)
	}

	dcCertP521.Leaf, err = x509.ParseCertificate(dcCertP521.Certificate[0])
	if err != nil {
		panic(err)
	}
	dcTestCerts["dcP521"] = dcCertP521

	// The delegation Ed25519 certificate.
	dcCertEd25519 := new(Certificate)
	*dcCertEd25519, err = X509KeyPair([]byte(delegatorCertEd25519PEM), []byte(delegatorKeyEd25519PEM))
	if err != nil {
		panic(err)
	}

	dcCertEd25519.Leaf, err = x509.ParseCertificate(dcCertEd25519.Certificate[0])
	if err != nil {
		panic(err)
	}
	dcTestCerts["dcEd25519"] = dcCertEd25519

	// The delegation ML-DSA-44 certificate.
	dcCertMLDSA44 := new(Certificate)
	*dcCertMLDSA44, err = X509KeyPair([]byte(delegatorCertMLDSA44PEM), []byte(delegatorKeyMLDSA44PEM))
	if err != nil {
		panic(err)
	}
	dcCertMLDSA44.Leaf, err = x509.ParseCertificate(dcCertMLDSA44.Certificate[0])
	if err != nil {
		panic(err)
	}
	dcTestCerts["dcMLDSA44"] = dcCertMLDSA44

	// The non-delegation certificate.
	noDcCert := new(Certificate)
	*noDcCert, err = X509KeyPair([]byte(nonDelegatorCertPEM), []byte(nonDelegatorKeyPEM))
	if err != nil {
		panic(err)
	}
	noDcCert.Leaf, err = x509.ParseCertificate(noDcCert.Certificate[0])
	if err != nil {
		panic(err)
	}
	dcTestCerts["no dc"] = noDcCert

	// The root certificates for the peer.
	dcTestConfig.RootCAs = x509.NewCertPool()

	for _, c := range dcTestCerts {
		dcRoot, err := x509.ParseCertificate(c.Certificate[len(c.Certificate)-1])
		if err != nil {
			panic(err)
		}
		dcTestConfig.RootCAs.AddCert(dcRoot)
	}

	for i := range dcTestDCSignatureScheme {
		dc, err := dcCertP256.NewDelegatedCredential(false, dcNow.Add(maxDelegatetdCredentialLifetime), ECDSAWithP256AndSHA256, dcTestDCSignatureScheme[i])
		if err != nil {
			panic(err)
		}
		serverDC = append(serverDC, dc)

		dc, err = dcCertP256.NewDelegatedCredential(true, dcNow.Add(maxDelegatetdCredentialLifetime), ECDSAWithP256AndSHA256, dcTestDCSignatureScheme[i])
		if err != nil {
			panic(err)
		}
		clientDC = append(clientDC, dc)
	}
}

func delegagedCredentialsEqual(dc, dc2 *DelegatedCredential) error {
	if dc2.Credential.ValidTime != dc.Credential.ValidTime {
		return fmt.Errorf("ValidTime mismatch: got %d; want %d", dc2.Credential.ValidTime, dc.Credential.ValidTime)
	}

	if dc2.Credential.CertVerifyAlgorithm != dc.Credential.CertVerifyAlgorithm {
		return fmt.Errorf("scheme mismatch: got %04x; want %04x", dc2.Credential.CertVerifyAlgorithm, dc.Credential.CertVerifyAlgorithm)
	}

	if !dc2.Credential.PublicKey.(interface{ Equal(x crypto.PublicKey) bool }).Equal(dc.Credential.PublicKey) {
		return fmt.Errorf("PublicKey mismatch")
	}

	if dc2.Algorithm != dc.Algorithm {
		return fmt.Errorf("Algorithm mismatch: got %d; want %d", dc2.Algorithm, dc.Algorithm)
	}

	if !bytes.Equal(dc2.Signature, dc.Signature) {
		return fmt.Errorf("Signature mismatch: got %d; want %d", dc2.Signature, dc.Signature)
	}

	return nil
}

// Test encoding/decoding of Delegated Credentials.
func TestDelegatedCredentialMarshal(t *testing.T) {
	initDCTest()
	cert := dcTestCerts["dcEd25519"]

	for _, sig := range dcTestDCSignatureScheme {
		dc, err := cert.NewDelegatedCredential(false, dcNow, Ed25519, sig)
		if err != nil {
			t.Fatal(err)
		}

		raw, err := dc.marshal()
		if err != nil {
			t.Error(err)
		}

		dc2, err := parseDelegatedCredential(raw)
		if err != nil {
			t.Error(err)
		}

		err = delegagedCredentialsEqual(&dc, &dc2)
		if err != nil {
			t.Error(err)
		}
	}
}

var dcServerTests = []struct {
	clientDCSupport bool
	clientMaxVers   uint16
	serverMaxVers   uint16
	expectSuccess   bool
	expectDC        bool
	name            string
}{
	{true, VersionTLS13, VersionTLS13, true, true, "tls13: DC client support"},
	{false, VersionTLS13, VersionTLS13, true, false, "DC not client support"},
	{true, VersionTLS12, VersionTLS13, true, false, "client using TLS 1.2. No DC is supported in that version."},
	{true, VersionTLS13, VersionTLS12, true, false, "server using TLS 1.2. No DC is supported in that version."},
	{true, VersionTLS11, VersionTLS13, true, false, "client using TLS 1.1. No DC is supported in that version."},
	{true, VersionTLS13, VersionTLS10, false, false, "server using TLS 1.0. No DC is supported in that version."},
}

var dcClientTests = []struct {
	serverDCSupport bool
	clientMaxVers   uint16
	serverMaxVers   uint16
	expectSuccess   bool
	expectDC        bool
	name            string
}{
	{true, VersionTLS13, VersionTLS13, true, true, "tls13: DC server support"},
	{false, VersionTLS13, VersionTLS13, true, false, "DC not server support"},
	{true, VersionTLS12, VersionTLS13, true, false, "client using TLS 1.2. No DC is supported in that version."},
	{true, VersionTLS13, VersionTLS12, true, false, "server using TLS 1.2. No DC is supported in that version."},
	{true, VersionTLS11, VersionTLS13, true, false, "client using TLS 1.1. No DC is supported in that version."},
	{true, VersionTLS13, VersionTLS10, false, false, "server using TLS 1.0. No DC is supported in that version."},
}

// dcCount defines the delegated credential to be used as returned by the
// getCertificate or getClientCertificate callback. This allows to use
// delegated credentials with different algorithms at each run of the
// tests.
var dcCount int

// Checks that the client suppports a version >= 1.3 and accepts Delegated
// Credentials. If so, it returns the delegation certificate; otherwise it
// returns a non-delegated certificate.
func testServerGetCertificate(ch *ClientHelloInfo) (*Certificate, error) {
	versOk := slices.ContainsFunc(ch.SupportedVersions, func(v uint16) bool { return v >= VersionTLS13 })
	if !versOk || len(ch.SignatureSchemesDC) <= 0 {
		return dcTestCerts["no dc"], nil
	}

	serverCert := dcTestCerts["dcP256"]
	serverCert.DelegatedCredentials = serverDC[dcCount:]
	return serverCert, nil
}

// Used when the server doesn't support DCs.
// This function always returns a non-DC cert.
func testServerGetCertificateNoDC(ch *ClientHelloInfo) (*Certificate, error) {
	return dcTestCerts["no dc"], nil
}

// Checks that the client suppports a version >= 1.3 and accepts Delegated
// Credentials. If so, it returns the delegation certificate; otherwise it
// returns a non-Delegated certificate.
func testClientGetCertificate(cr *CertificateRequestInfo) (*Certificate, error) {
	if cr.Version < VersionTLS13 || len(cr.SignatureSchemesDC) <= 0 {
		return dcTestCerts["no dc"], nil
	}

	clientCert := dcTestCerts["dcP256"]
	clientCert.DelegatedCredentials = clientDC[dcCount:]
	return clientCert, nil
}

// Tests the handshake and one round of application data. Returns true if the
// connection correctly used a Delegated Credential.
func testConnWithDC(t *testing.T, clientMsg, serverMsg string, clientConfig, serverConfig *Config, peer string) (bool, error) {
	ln := newLocalListener(t)
	defer ln.Close()

	serverCh := make(chan *Conn, 1)
	var serverErr error
	go func() {
		serverConn, err := ln.Accept()
		if err != nil {
			serverErr = err
			serverCh <- nil
			return
		}
		server := Server(serverConn, serverConfig)
		if err := server.Handshake(); err != nil {
			serverErr = fmt.Errorf("handshake error: %v", err)
			serverCh <- nil
			return
		}
		serverCh <- server
	}()
	client, err := Dial("tcp", ln.Addr().String(), clientConfig)

	if err != nil {
		return false, err
	}
	defer client.Close()

	server := <-serverCh
	if server == nil {
		return false, serverErr
	}

	bufLen := max(len(serverMsg), len(clientMsg))
	buf := make([]byte, bufLen)

	client.Write([]byte(clientMsg))
	n, err := server.Read(buf)
	if err != nil || n != len(clientMsg) || string(buf[:n]) != clientMsg {
		return false, fmt.Errorf("Server read = %d, buf= %q; want %d, %s", n, buf, len(clientMsg), clientMsg)
	}

	server.Write([]byte(serverMsg))
	n, err = client.Read(buf)
	if n != len(serverMsg) || err != nil || string(buf[:n]) != serverMsg {
		return false, fmt.Errorf("Client read = %d, %v, data %q; want %d, nil, %s", n, err, buf, len(serverMsg), serverMsg)
	}

	switch peer {
	case "server":
		return (server.verifiedDC != nil), nil
	case "client":
		return (client.verifiedDC != nil), nil
	case "both":
		return (client.verifiedDC != nil && server.verifiedDC != nil), nil
	}

	return false, nil
}

// Test the server authentication with the Delegated Credential extension.
func TestDCHandshakeServerAuth(t *testing.T) {
	serverMsg := "hello, client"
	clientMsg := "hello, server"
	initDCTest()
	clientConfig := dcTestConfig.Clone()
	serverConfig := dcTestConfig.Clone()

	for i, test := range dcServerTests {
		clientConfig.DelegatedCredential = test.clientDCSupport
		for dcCount = 0; dcCount < len(dcTestDCSignatureScheme); dcCount++ {
			if test.serverMaxVers < VersionTLS13 {
				t.Logf("Server doesn't support DCs, not offering. test %d", i)
				serverConfig.GetCertificate = testServerGetCertificateNoDC
			} else {
				serverConfig.GetCertificate = testServerGetCertificate
			}

			clientConfig.MaxVersion = test.clientMaxVers
			serverConfig.MaxVersion = test.serverMaxVers
			usedDC, err := testConnWithDC(t, clientMsg, serverMsg, clientConfig, serverConfig, "client")

			if err != nil && test.expectSuccess {
				t.Errorf("test #%d (%s) with signature algorithm #%d fails: %s", i, test.name, dcCount, err.Error())
			} else if err == nil && !test.expectSuccess {
				t.Errorf("test #%d (%s) with signature algorithm #%d succeeds; expected failure", i, test.name, dcCount)
			}

			if usedDC != test.expectDC {
				t.Errorf("test #%d (%s) with signature algorithm #%d usedDC = %v; expected %v", i, test.name, dcCount, usedDC, test.expectDC)
			}
		}
	}
}

// Test the client authentication with the Delegated Credential extension.
func TestDCHandshakeClientAuth(t *testing.T) {
	clientMsg := "hello, server"
	serverMsg := "hello, client"

	initDCTest()
	serverConfig := dcTestConfig.Clone()
	serverConfig.ClientAuth = RequestClientCert
	serverConfig.GetCertificate = testServerGetCertificate
	clientConfig := dcTestConfig.Clone()
	clientConfig.GetClientCertificate = testClientGetCertificate

	for j, test := range dcClientTests {
		serverConfig.DelegatedCredential = test.serverDCSupport

		for dcCount = 0; dcCount < len(dcTestDCSignatureScheme); dcCount++ {
			serverConfig.MaxVersion = test.serverMaxVers
			clientConfig.MaxVersion = test.clientMaxVers

			usedDC, err := testConnWithDC(t, clientMsg, serverMsg, clientConfig, serverConfig, "server")

			if err != nil && test.expectSuccess {
				t.Errorf("test #%d (%s) with signature algorithm #%d fails: %s", j, test.name, dcCount, err.Error())
			} else if err == nil && !test.expectSuccess {
				t.Errorf("test #%d (%s) with signature algorithm #%d succeeds; expected failure", j, test.name, dcCount)
			}

			if usedDC != test.expectDC {
				t.Errorf("test #%d (%s) with signature algorithm #%d usedDC = %v; expected %v", j, test.name, dcCount, usedDC, test.expectDC)
			}
		}
	}
}

// Test server and client authentication with the Delegated Credential extension.
func TestDCHandshakeClientAndServerAuth(t *testing.T) {
	clientMsg := "hello, server"
	serverMsg := "hello, client"

	initDCTest()
	serverConfig := dcTestConfig.Clone()
	serverConfig.ClientAuth = RequestClientCert
	serverConfig.GetCertificate = testServerGetCertificate
	clientConfig := dcTestConfig.Clone()
	clientConfig.GetClientCertificate = testClientGetCertificate

	serverConfig.DelegatedCredential = true
	clientConfig.DelegatedCredential = true

	serverConfig.MaxVersion = VersionTLS13
	clientConfig.MaxVersion = VersionTLS13

	usedDC, err := testConnWithDC(t, clientMsg, serverMsg, clientConfig, serverConfig, "both")

	if err != nil {
		t.Errorf("test server and client auth fails: %s", err.Error())
	}

	if usedDC != true {
		t.Errorf("test server and client auth does not succeed")
	}
}
