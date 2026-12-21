// Copyright 2023 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build linux || freebsd

package tls

import (
	"io"
	"net"
	"os"
	"syscall"
)

var _ osFile = (*os.File)(nil)

// osFile is the minimum interface needed to sendfile to the connection.
type osFile interface {
	Fd() uintptr
	Stat() (os.FileInfo, error)
	SyscallConn() (syscall.RawConn, error)
}

var _ tcpConn = (*net.TCPConn)(nil)

// tcpConn is the minimum interface needed to splice to/from the connection.
// It intentionally omits ReadFrom so that wrappers which hide ReadFrom (like
// the one used by genericReadFrom) still satisfy it in WriteTo.
type tcpConn interface {
	SetLinger(sec int) error
	SyscallConn() (syscall.RawConn, error)
}

var _ tcpConn = (*net.TCPConn)(nil)

// netTCPConn additionally requires ReadFrom, which is used directly by
// Conn.ReadFrom when kernel TX is active.
type netTCPConn interface {
	tcpConn
	ReadFrom(r io.Reader) (int64, error)
}

// noReadFrom can be embedded alongside another type to
// hide the ReadFrom method of that other type.
type noReadFrom struct{}

// ReadFrom hides another ReadFrom method.
// It should never be called.
func (noReadFrom) ReadFrom(io.Reader) (int64, error) {
	panic("can't happen")
}

type connWithoutReadFrom struct {
	*Conn
	noReadFrom
}

type cipherKernel struct {
	cipher any
}

func (c *cipherKernel) Update(cipher any) {
	c.cipher = cipher
}

func (c *cipherKernel) Unwrap() any {
	return c.cipher
}

func (c *halfConn) useKernel() {
	c.cipher = &cipherKernel{cipher: c.cipher}
}

func (c *halfConn) usingKernel() (ok bool) {
	_, ok = c.cipher.(*cipherKernel)
	return
}

func (c *Conn) KernelTX() bool {
	c.handshakeMutex.Lock()
	defer c.handshakeMutex.Unlock()

	return c.out.usingKernel()
}

func (c *Conn) KernelRX() bool {
	c.handshakeMutex.Lock()
	defer c.handshakeMutex.Unlock()

	return c.in.usingKernel()
}
