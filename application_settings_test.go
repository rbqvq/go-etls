// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"testing"

	"gitlab.com/CoiaPrant/lib/net/transport/tls/application_settings/h2"
	"gitlab.com/CoiaPrant/lib/testing/testenv"
)

func TestALPS(t *testing.T) {
	testenv.MustHaveExternalNetwork(t)

	config := &Config{
		NextProtos:        []string{"h2", "http/1.1"},
		NextProtoSettings: map[string][]byte{"h2": nil},
		Extensions:        fullClientExtensions(),
	}
	c, err := Dial("tcp", "www.google.com:443", config)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	connState := c.ConnectionState()
	if connState.NegotiatedProtocol != "h2" {
		t.Skipf("ALPS requires ALPN=h2, negotiated: %q", connState.NegotiatedProtocol)
		return
	}

	frames, err := h2.Parse(connState.ServerProtocolSetting)
	if err != nil {
		t.Fatalf("Failed to parse server protocol setting: %v", err)
		return
	}

	for i := range frames {
		t.Logf("\n%#v", frames[i])
	}
}
