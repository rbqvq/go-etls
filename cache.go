// Copyright 2022 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"crypto/x509"
	"runtime"
	"weak"

	"github.com/puzpuzpuz/xsync/v4"
)

// weakCertCache provides a cache of *x509.Certificates, allowing multiple
// connections to reuse parsed certificates, instead of re-parsing the
// certificate for every connection, which is an expensive operation.
type weakCertCache struct {
	cache *xsync.Map[string, weak.Pointer[x509.Certificate]]
}

func (wcc *weakCertCache) newCert(der []byte) (*x509.Certificate, error) {
	cacheKey := string(der)
	v, _ := wcc.cache.Load(cacheKey)
	if ret := v.Value(); ret != nil {
		return ret, nil
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}

	var ret *x509.Certificate
	wcc.cache.Compute(cacheKey, func(v weak.Pointer[x509.Certificate], loaded bool) (weak.Pointer[x509.Certificate], xsync.ComputeOp) {
		if ret = v.Value(); ret != nil {
			return v, xsync.CancelOp
		}

		ret = cert
		runtime.AddCleanup(cert, wcc.onCleanup, cacheKey)
		return weak.Make(cert), xsync.UpdateOp
	})
	return ret, nil
}

func (wcc *weakCertCache) onCleanup(key string) {
	wcc.cache.Compute(key, func(v weak.Pointer[x509.Certificate], loaded bool) (newValue weak.Pointer[x509.Certificate], op xsync.ComputeOp) {
		if v.Value() == nil {
			return v, xsync.DeleteOp
		}

		return v, xsync.CancelOp
	})
}

var globalCertCache = &weakCertCache{
	cache: xsync.NewMap[string, weak.Pointer[x509.Certificate]](),
}
