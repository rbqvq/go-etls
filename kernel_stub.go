// Copyright 2023 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build !(linux || freebsd)

package tls

import "io"

type KernelOptions struct{}

type cipherKernel struct{}

func (c *cipherKernel) Update(cipher any) {
	panic("unreachable")
}

func (c *cipherKernel) Unwrap() any {
	panic("unreachable")
}

type platform struct{}

func (c *halfConn) usingKernel() (ok bool) {
	return false
}

func (c *Conn) KernelTX() bool {
	return false
}

func (c *Conn) KernelRX() bool {
	return false
}

func (c *Conn) setup() error {
	return nil
}

func (c *Conn) keyUpdate() error {
	return nil
}

func (c *Conn) keyUpdateRX() error {
	return nil
}

func (c *Conn) keyUpdateTX() error {
	return nil
}

func (c *Conn) readKernelRecord() (typ recordType, data []byte, err error) {
	panic("not implement")
}

func (c *Conn) writeKernelRecord(typ recordType, data []byte) (n int, err error) {
	panic("not implement")
}

func (c *Conn) WriteTo(w io.Writer) (int64, error) {
	if err := c.ConfirmHandshake(); err != nil {
		return 0, err
	}

	c.in.Lock()
	defer c.in.Unlock()

	return c.writeToLocked(w)
}
