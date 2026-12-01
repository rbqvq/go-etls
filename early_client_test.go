// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/rogpeppe/go-internal/testenv"
)

var CI = os.Getenv("CI") != ""

func TestEarlyClient(t *testing.T) {
	testenv.MustHaveExternalNetwork(t)

	if CI {
		t.Skip("TestEarlyClient is flaky on CI, skipping for now")
		return
	}

	config := &Config{
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		ServerName:         "www.google.com",
		NextProtos:         []string{"http/1.1"},
		AllowEarlyData:     true,
		ClientSessionCache: NewLRUClientSessionCache(1),
	}

	c, err := Dial("tcp", "www.google.com:https", config)
	if err != nil {
		t.Fatal(err)
		return
	}

	r := &http.Request{
		Method:     http.MethodGet,
		URL:        &url.URL{Scheme: "https", Host: "www.google.com", Path: "/generate_204"},
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     make(http.Header),
		Host:       "www.google.com",
	}

	if err = r.Write(c); err != nil {
		t.Fatal(err)
		return
	}

	// NewSessionTicket is post-handshake message.
	var tmp [1]byte
	c.SetReadDeadline(time.Now().Add(time.Second))
	c.Read(tmp[:])
	c.Close()

	c, err = EarlyClient(config)
	if err != nil {
		t.Fatal(err)
		return
	}

	if err = r.Write(c.EarlyWriter()); err != nil {
		t.Fatal(err)
		return
	}

	conn, err := net.Dial("tcp", "www.google.com:https")
	if err != nil {
		t.Fatal(err)
		return
	}

	if err = c.Attach(conn); err != nil {
		t.Fatal(err)
		return
	}

	if err = c.Handshake(); err != nil {
		t.Fatal(err)
		return
	}

	if !c.ConnectionState().EarlyDataAccepted {
		t.Fatal("server rejected early data")
		return
	}
	c.Close()
}
