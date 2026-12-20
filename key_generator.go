// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"crypto"
	"io"

	sm2ecdh "github.com/emmansun/gmsm/ecdh"
	"gitlab.com/CoiaPrant/lib/crypto/dh"
)

var defaultKeyGenerator keyGenerator = &keyGeneratorIndependent{}

type keyGenerator interface {
	GenerateKeyDH(rand io.Reader, curveID CurveID, group dh.Group) (*dh.PrivateKey, error)
	GenerateKeySM2(rand io.Reader, curveID CurveID, curve sm2ecdh.Curve) (*sm2ecdh.PrivateKey, error)
	GenerateKeyKEM(rand io.Reader, curveID CurveID, f kemPrivateKeyGenerator) (crypto.Decapsulator, error)
}

type keyGeneratorIndependent struct{}

func (keyGeneratorIndependent) GenerateKeyDH(rand io.Reader, _ CurveID, group dh.Group) (*dh.PrivateKey, error) {
	return group.GenerateKey(rand)
}

func (keyGeneratorIndependent) GenerateKeySM2(rand io.Reader, _ CurveID, curve sm2ecdh.Curve) (*sm2ecdh.PrivateKey, error) {
	return curve.GenerateKey(rand)
}

func (keyGeneratorIndependent) GenerateKeyKEM(rand io.Reader, _ CurveID, f kemPrivateKeyGenerator) (crypto.Decapsulator, error) {
	return f(rand)
}

type keyGeneratorShared struct {
	dh  map[CurveID]*dh.PrivateKey
	sm2 map[CurveID]*sm2ecdh.PrivateKey
	kem map[CurveID]crypto.Decapsulator
}

func newKeyGeneratorShared() keyGenerator {
	return &keyGeneratorShared{
		dh:  make(map[CurveID]*dh.PrivateKey),
		sm2: make(map[CurveID]*sm2ecdh.PrivateKey),
		kem: make(map[CurveID]crypto.Decapsulator),
	}
}

func (g *keyGeneratorShared) GenerateKeyDH(rand io.Reader, curveID CurveID, group dh.Group) (*dh.PrivateKey, error) {
	priv, ok := g.dh[curveID]
	if ok {
		return priv, nil
	}

	priv, err := group.GenerateKey(rand)
	if err != nil {
		return nil, err
	}

	g.dh[curveID] = priv
	return priv, nil
}

func (g *keyGeneratorShared) GenerateKeySM2(rand io.Reader, curveID CurveID, curve sm2ecdh.Curve) (*sm2ecdh.PrivateKey, error) {
	priv, ok := g.sm2[curveID]
	if ok {
		return priv, nil
	}

	priv, err := curve.GenerateKey(rand)
	if err != nil {
		return nil, err
	}

	g.sm2[curveID] = priv
	return priv, nil
}

func (g *keyGeneratorShared) GenerateKeyKEM(rand io.Reader, curveID CurveID, f kemPrivateKeyGenerator) (crypto.Decapsulator, error) {
	priv, ok := g.kem[curveID]
	if ok {
		return priv, nil
	}

	priv, err := f(rand)
	if err != nil {
		return nil, err
	}

	g.kem[curveID] = priv
	return priv, nil
}
