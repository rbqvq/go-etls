// Copyright 2024 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"errors"
	"io"
	"net"
	"time"
	"unsafe"

	"github.com/blang/semver/v4"
	libunsafe "gitlab.com/CoiaPrant/lib/unsafe"
	"gitlab.com/go-extension/tls/internal/uname"
	iunix "gitlab.com/go-extension/tls/internal/unix"
	"golang.org/x/sys/unix"
)

type KernelOptions struct {
	TX, RX bool
}

type platform struct{}

var (
	cmsgSpaceRecv = unix.CmsgSpace(iunix.SizeofTLSGetRecord)
	cmsgLenRecv   = unix.CmsgLen(iunix.SizeofTLSGetRecord)
	cmsgSpaceSend = unix.CmsgSpace(1)
	cmsgLenSend   = unix.CmsgLen(1)
	cmsgOffset    = unix.CmsgLen(0)
)

type kernelCapabilities struct {
	TLS, TLS_CBC bool

	TLS_1_3_RX bool
	TLS_CBC_RX bool

	TLS_CHACHA20_POLY1305 bool
}

var kernel kernelCapabilities

func init() {
	var utsname unix.Utsname
	if err := unix.Uname(&utsname); err != nil {
		return
	}

	kernelVersion, err := uname.ParseRelease(unix.ByteSliceToString(utsname.Release[:]))
	if err != nil {
		return
	}

	switch {
	case kernelVersion.GTE(semver.Version{Major: 14}):
		kernel.TLS_CBC_RX = true
		fallthrough
	case kernelVersion.GTE(semver.Version{Major: 13, Minor: 2}):
		kernel.TLS_1_3_RX = true
		fallthrough
	case kernelVersion.GTE(semver.Version{Major: 13, Minor: 1}):
		kernel.TLS_CHACHA20_POLY1305 = true
		fallthrough
	case kernelVersion.GTE(semver.Version{Major: 13}):
	default:
		return
	}

	ret, err := unix.Sysctl("kern.ipc.tls.enable")
	if err != nil {
		return
	}
	kernel.TLS = ret == "\x01"

	ret, err = unix.Sysctl("kern.ipc.tls.cbc_enable")
	if err != nil {
		return
	}
	kernel.TLS_CBC = ret == "\x01"
}

func (c *Conn) setup() error {
	c.out.Lock()
	defer c.out.Unlock()

	if c.quic != nil {
		return nil
	}

	if !kernel.TLS {
		return nil
	}

	switch {
	case c.config.KernelOptions.TX:
	case c.config.KernelOptions.RX:
	default:
		return nil
	}

	conn, ok := c.conn.(netTCPConn)
	if !ok {
		return nil
	}

	rawConn, err := conn.SyscallConn()
	if err != nil {
		return nil
	}

	rawConn.Control(func(fd uintptr) {
		c.setupRX(fd)
		c.setupTX(fd)
	})
	switch {
	case c.in.usingKernel():
	case c.out.usingKernel():
	default:
		return nil
	}

	c.rawConn = rawConn
	return nil

}

func (c *Conn) setupRX(fd uintptr) {
	if !c.config.KernelOptions.RX {
		return
	}

	info := c.buildKernelRX()
	if info == nil {
		return
	}

	err := unix.SetsockoptString(int(fd), unix.IPPROTO_TCP, iunix.TCP_RXTLS_ENABLE, libunsafe.DataString(info))
	if err != nil {
		return
	}
	c.in.useKernel()
}

func (c *Conn) setupTX(fd uintptr) {
	if !c.config.KernelOptions.TX {
		return
	}

	info := c.buildKernelTX()
	if info == nil {
		return
	}

	err := unix.SetsockoptString(int(fd), unix.IPPROTO_TCP, iunix.TCP_TXTLS_ENABLE, libunsafe.DataString(info))
	if err != nil {
		return
	}
	c.out.useKernel()
}

func (c *Conn) keyUpdate() error {
	if c.rawConn == nil {
		return nil
	}

	return errors.New("tls: current kernel does not support keyUpdate")
}

func (c *Conn) keyUpdateRX() error {
	return nil
}

func (c *Conn) keyUpdateTX() error {
	return nil
}

func (c *Conn) readKernelRecord() (recordType, []byte, error) {
	if c.rawInput.Len() < maxPlaintext {
		c.rawInput.Grow(maxPlaintext - c.rawInput.Len())
	}

	data := c.rawInput.Bytes()[:maxPlaintext]

	// cmsg for record type
	buffer := make([]byte, cmsgSpaceRecv)
	cmsg := (*unix.Cmsghdr)(unsafe.Pointer(&buffer[0]))
	cmsg.SetLen(cmsgLenRecv)

	var iov unix.Iovec
	iov.Base = &data[0]
	iov.SetLen(len(data))

	var msg unix.Msghdr
	msg.Control = &buffer[0]
	msg.SetControllen(cmsgSpaceRecv)
	msg.Iov = &iov
	msg.Iovlen = 1

	var n int
	var err error
	er := c.rawConn.Read(func(fd uintptr) bool {
		for {
			n, err = recvmsg(int(fd), &msg, 0)
			switch {
			case errors.Is(err, unix.EINTR):
				continue
			case errors.Is(err, unix.ENOBUFS):
				continue
			case errors.Is(err, unix.EAGAIN):
			case errors.Is(err, unix.EWOULDBLOCK):
			default:
				return true
			}
			return false
		}
	})
	if er != nil {
		if e, ok := er.(net.Error); ok && e.Temporary() {
			return 0, nil, er
		}
		c.sendAlert(alertInternalError)
		return 0, nil, c.in.setErrorLocked(er)
	}

	switch {
	case err == nil:
	case errors.Is(err, unix.EINVAL):
		return 0, nil, c.in.setErrorLocked(c.sendAlert(alertProtocolVersion))
	case errors.Is(err, unix.EMSGSIZE):
		return 0, nil, c.in.setErrorLocked(c.sendAlert(alertRecordOverflow))
	case errors.Is(err, unix.EBADMSG):
		return 0, nil, c.in.setErrorLocked(c.sendAlert(alertBadRecordMAC))
	default:
		c.sendAlert(alertInternalError)
		return 0, nil, c.in.setErrorLocked(err)
	}

	if cmsg.Level != unix.IPPROTO_TCP || cmsg.Type != iunix.TLS_GET_RECORD_TYPE {
		if n == 0 {
			return 0, nil, c.in.setErrorLocked(io.EOF)
		}
		return 0, nil, c.in.setErrorLocked(c.sendAlert(alertInternalError))
	}

	hdr := (*iunix.TLS_GET_RECORD)(unsafe.Pointer(&buffer[cmsgOffset]))
	return recordType(hdr.Type), data[:n], nil
}

func (c *Conn) writeKernelRecord(typ recordType, data []byte) (int, error) {
	if typ == recordTypeApplicationData {
		return c.write(data)
	}

	// cmsg for record type
	buffer := make([]byte, cmsgSpaceSend)
	cmsg := (*unix.Cmsghdr)(unsafe.Pointer(&buffer[0]))
	cmsg.SetLen(cmsgLenSend)
	buffer[cmsgOffset] = byte(typ)
	cmsg.Level = unix.IPPROTO_TCP
	cmsg.Type = iunix.TLS_SET_RECORD_TYPE

	var iov unix.Iovec
	if n := len(data); n > 0 {
		iov.Base = &data[0]
		iov.SetLen(n)
	}

	var msg unix.Msghdr
	msg.Control = &buffer[0]
	msg.Controllen = cmsg.Len
	msg.Iov = &iov
	msg.Iovlen = 1

	var n int
	var err error
	ew := c.rawConn.Write(func(fd uintptr) bool {
		const maxRetry = 36 // ~2s
		const maxBackoff = 64 * time.Millisecond
		backoff := time.Millisecond

		var count int
		for {
			n, err = sendmsg(int(fd), &msg, 0)
			switch {
			case errors.Is(err, unix.EINTR):
				continue
			case errors.Is(err, unix.ENOBUFS):
				count++
				if count >= maxRetry {
					// We have retried enough, return with the error.
					return true
				}

				time.Sleep(backoff)
				if backoff >= maxBackoff {
					continue
				}
				backoff *= 2
				continue
			case errors.Is(err, unix.EAGAIN):
			case errors.Is(err, unix.EWOULDBLOCK):
			default:
				return true
			}
			return false
		}
	})
	if ew != nil {
		return 0, ew
	}
	return n, err
}

func (c *Conn) ReadFrom(r io.Reader) (int64, error) {
	if c.isClosed.Load() {
		return 0, net.ErrClosed
	}

	if err := c.ConfirmHandshake(); err != nil {
		return 0, err
	}

	if !c.KernelTX() {
		return io.Copy(connWithoutReadFrom{Conn: c}, r)
	}

	// If the reader is not a regular file, we use io.Copy to avoid the BEAST attack.
	var R io.Reader = r
	if lr, ok := r.(*io.LimitedReader); ok {
		R = lr.R
	}
	file, ok := R.(osFile)
	if !ok {
		return io.Copy(connWithoutReadFrom{Conn: c}, r)
	}
	if info, err := file.Stat(); err != nil || !info.Mode().IsRegular() {
		return io.Copy(connWithoutReadFrom{Conn: c}, r)
	}

	c.out.Lock()
	defer c.out.Unlock()

	if err := c.out.err; err != nil {
		return 0, err
	}

	if c.closeNotifySent {
		return 0, errShutdown
	}

	if err := c.randomizeIV(); err != nil {
		return 0, err
	}

	return c.conn.(netTCPConn).ReadFrom(r)
}

func (c *Conn) WriteTo(w io.Writer) (int64, error) {
	if err := c.ConfirmHandshake(); err != nil {
		return 0, err
	}

	c.in.Lock()
	defer c.in.Unlock()

	// Don't use io.Copy here.
	//
	// Unlike Linux, record types are silently discarded on read() instead of
	// causing an error.
	//
	// It should use recvmsg() to read the record type, but io.Copy uses read() instead.
	//
	// This can cause control and application data records to be mixed up.
	return c.writeToLocked(w)
}

//go:linkname recvmsg golang.org/x/sys/unix.recvmsg
func recvmsg(fd int, msg *unix.Msghdr, flags int) (n int, err error)

//go:linkname sendmsg golang.org/x/sys/unix.sendmsg
func sendmsg(fd int, msg *unix.Msghdr, flags int) (n int, err error)
