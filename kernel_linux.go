// Copyright 2023 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"errors"
	"io"
	"math"
	"net"
	"os"
	"os/exec"
	"syscall"
	"unsafe"

	"github.com/blang/semver/v4"
	libio "gitlab.com/CoiaPrant/lib/io"
	"gitlab.com/CoiaPrant/lib/syscall/splice"
	libunsafe "gitlab.com/CoiaPrant/lib/unsafe"
	"gitlab.com/go-extension/tls/internal/uname"
	iunix "gitlab.com/go-extension/tls/internal/unix"
	"golang.org/x/sys/unix"
)

type KernelOptions struct {
	TX, RX bool

	// RX_EXPECT_NO_PAD expects the sender to not pad records. (TLS 1.3 only)
	//
	// This allows the data to be decrypted directly into user space buffers with TLS 1.3.
	// This optimization is safe to enable only if the remote end is trusted,
	// otherwise it is an attack vector to doubling the TLS processing cost.
	//
	// See https://www.kernel.org/doc/html/v7.2/networking/tls.html
	RX_EXPECT_NO_PAD bool
}

type platform struct {
	// spliceError transfers an error observed by splice on the kernel TLS RX
	// socket to readKernelRecord's recvmsg callback.
	//
	// A splice EINVAL on a kernel TLS RX socket can mean two things:
	//   - a control message is required (cmsg required). In that case
	//     readRecord will not return EAGAIN, because the staging buffer must
	//     already contain data for the cmsg-required condition to occur.
	//   - the socket has no pending data (EAGAIN), which indicates an
	//     unrecoverable protocol error.
	//
	// If recvmsg returns EAGAIN while spliceError is set, the callback returns
	// spliceError immediately instead of polling again. This prevents
	// readKernelRecord from sleeping forever after a protocol error: returning
	// false would let the runtime poller re-arm epoll and wait for an fd that
	// may never become readable again.
	//
	// It is set by WriteTo on the RX path.
	spliceError error
}

var (
	cmsgSpace  = unix.CmsgSpace(1)
	cmsgLen    = unix.CmsgLen(1)
	cmsgOffset = unix.CmsgLen(0)
)

type kernelCapabilities struct {
	TLS                    bool
	TLS_RX                 bool
	TLS_1_3_TX, TLS_1_3_RX bool

	TLS_TX_ZEROCOPY    bool
	TLS_RX_NOPADDING   bool
	TLS_TX_MAX_PAYLOAD bool

	TLS_AES_256_GCM       bool
	TLS_AES_128_CCM       bool
	TLS_CHACHA20_POLY1305 bool
	TLS_SM4               bool
	TLS_ARIA_GCM          bool

	TLS_KeyUpdate bool
}

var kernel kernelCapabilities

func init() {
	// try load kernel tls module
	exec.Command("modprobe", "tls").Run()

	// when tls kmod is loaded, /sys/module/tls is present
	if _, err := os.Stat("/sys/module/tls"); err != nil {
		return
	}

	var utsname unix.Utsname
	if err := unix.Uname(&utsname); err != nil {
		return
	}

	kernelVersion, err := uname.ParseRelease(unix.ByteSliceToString(utsname.Release[:]))
	if err != nil {
		return
	}

	switch {
	case kernelVersion.GTE(semver.Version{Major: 6, Minor: 19}):
		kernel.TLS_TX_MAX_PAYLOAD = true
		fallthrough
	case kernelVersion.GTE(semver.Version{Major: 6, Minor: 14}):
		kernel.TLS_KeyUpdate = true
		fallthrough
	case kernelVersion.GTE(semver.Version{Major: 6, Minor: 1}):
		kernel.TLS_ARIA_GCM = true
		fallthrough
	case kernelVersion.GTE(semver.Version{Major: 6}):
		kernel.TLS_1_3_RX = true
		kernel.TLS_RX_NOPADDING = true
		fallthrough
	case kernelVersion.GTE(semver.Version{Major: 5, Minor: 19}):
		kernel.TLS_TX_ZEROCOPY = true
		fallthrough
	case kernelVersion.GTE(semver.Version{Major: 5, Minor: 16}):
		kernel.TLS_SM4 = true
		fallthrough
	case kernelVersion.GTE(semver.Version{Major: 5, Minor: 11}):
		kernel.TLS_CHACHA20_POLY1305 = true
		fallthrough
	case kernelVersion.GTE(semver.Version{Major: 5, Minor: 2}):
		kernel.TLS_AES_128_CCM = true
		fallthrough
	case kernelVersion.GTE(semver.Version{Major: 5, Minor: 1}):
		kernel.TLS_AES_256_GCM = true
		kernel.TLS_1_3_TX = true
		fallthrough
	case kernelVersion.GTE(semver.Version{Major: 4, Minor: 17}):
		kernel.TLS_RX = true
		fallthrough
	case kernelVersion.GTE(semver.Version{Major: 4, Minor: 13}):
		kernel.TLS = true
	}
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
		err := unix.SetsockoptString(int(fd), unix.SOL_TCP, unix.TCP_ULP, "tls")
		if err != nil {
			return
		}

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

	err := unix.SetsockoptString(int(fd), unix.SOL_TLS, iunix.TLS_RX, libunsafe.DataString(info))
	if err != nil {
		return
	}
	c.in.useKernel()

	if c.vers < VersionTLS13 {
		return
	}

	if kernel.TLS_RX_NOPADDING && c.config.KernelOptions.RX_EXPECT_NO_PAD {
		unix.SetsockoptInt(int(fd), unix.SOL_TLS, iunix.TLS_RX_EXPECT_NO_PAD, 1)
	}
}

func (c *Conn) setupTX(fd uintptr) {
	if !c.config.KernelOptions.TX {
		return
	}

	info := c.buildKernelTX()
	if info == nil {
		return
	}

	err := unix.SetsockoptString(int(fd), unix.SOL_TLS, iunix.TLS_TX, libunsafe.DataString(info))
	if err != nil {
		return
	}
	c.out.useKernel()

	if kernel.TLS_TX_ZEROCOPY {
		unix.SetsockoptInt(int(fd), unix.SOL_TLS, iunix.TLS_TX_ZEROCOPY_RO, 1)
	}

	if kernel.TLS_TX_MAX_PAYLOAD {
		limit := int(c.out.limit)

		switch c.out.version {
		case VersionTLS13:
			limit--
		}

		unix.SetsockoptInt(int(fd), unix.SOL_TLS, iunix.TLS_TX_MAX_PAYLOAD_LEN, limit)
	}
}

func (c *Conn) keyUpdate() error {
	if c.rawConn == nil {
		return nil
	}

	if !kernel.TLS_KeyUpdate {
		return errors.New("tls: current kernel does not support keyUpdate")
	}

	return nil
}

func (c *Conn) keyUpdateRX() error {
	if !c.in.usingKernel() {
		return nil
	}
	info := c.buildKernelRX()

	var err error
	er := c.rawConn.Control(func(fd uintptr) {
		err = unix.SetsockoptString(int(fd), unix.SOL_TLS, iunix.TLS_RX, libunsafe.DataString(info))
	})
	if er != nil {
		return er
	}
	return err
}

func (c *Conn) keyUpdateTX() error {
	if !c.out.usingKernel() {
		return nil
	}
	info := c.buildKernelTX()

	var err error
	er := c.rawConn.Control(func(fd uintptr) {
		err = unix.SetsockoptString(int(fd), unix.SOL_TLS, iunix.TLS_TX, libunsafe.DataString(info))
	})
	if er != nil {
		return er
	}
	return err
}

func (c *Conn) readKernelRecord() (recordType, []byte, error) {
	if c.rawInput.Len() < maxPlaintext {
		c.rawInput.Grow(maxPlaintext - c.rawInput.Len())
	}

	data := c.rawInput.Bytes()[:maxPlaintext]

	// cmsg for record type
	buffer := make([]byte, cmsgSpace)
	cmsg := (*unix.Cmsghdr)(unsafe.Pointer(&buffer[0]))
	cmsg.SetLen(cmsgLen)

	var iov unix.Iovec
	iov.Base = &data[0]
	iov.SetLen(len(data))

	var msg unix.Msghdr
	msg.Control = &buffer[0]
	msg.Controllen = cmsg.Len
	msg.Iov = &iov
	msg.Iovlen = 1

	// Try to receive one record directly with recvmsg.
	//
	// If recvmsg returns anything other than EAGAIN, stop polling and let
	// the caller handle the data or error.
	//
	// If recvmsg returns EAGAIN but splice previously recorded
	// spliceError, report spliceError immediately and return true. This is
	// necessary to avoid the poller being re-armed and then sleeping
	// forever: after a splice EINVAL caused by an unrecoverable protocol
	// error, the socket may never become readable again. Returning false
	// here would leave RawConn.Read waiting on epoll with no wakeup.
	//
	// A cmsg-required EINVAL does not reach this path, because readRecord
	// will not return EAGAIN when the staging buffer has data.
	var n int
	var err error
	er := c.rawConn.Read(func(fd uintptr) bool {
		for {
			n, err = recvmsg(int(fd), &msg, 0)
			switch {
			case errors.Is(err, unix.EINTR):
				continue
			case errors.Is(err, unix.EAGAIN):
			case errors.Is(err, unix.EWOULDBLOCK):
			default:
				return true
			}
			if c.platform.spliceError != nil {
				err = c.platform.spliceError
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
		c.platform.spliceError = nil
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

	if cmsg.Level != unix.SOL_TLS || cmsg.Type != iunix.TLS_GET_RECORD_TYPE {
		if n == 0 {
			return 0, nil, c.in.setErrorLocked(io.EOF)
		}
		return 0, nil, c.in.setErrorLocked(c.sendAlert(alertInternalError))
	}

	typ := recordType(buffer[cmsgOffset])
	return typ, data[:n], nil
}

func (c *Conn) writeKernelRecord(typ recordType, data []byte) (int, error) {
	if typ == recordTypeApplicationData {
		return c.write(data)
	}

	// cmsg for record type
	buffer := make([]byte, cmsgSpace)
	cmsg := (*unix.Cmsghdr)(unsafe.Pointer(&buffer[0]))
	cmsg.SetLen(cmsgLen)
	buffer[cmsgOffset] = byte(typ)
	cmsg.Level = unix.SOL_TLS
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
		for {
			n, err = sendmsg(int(fd), &msg, 0)
			switch {
			case errors.Is(err, unix.EINTR):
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

	c.out.Lock()
	defer c.out.Unlock()

	if err := c.out.err; err != nil {
		return 0, err
	}

	if c.closeNotifySent {
		return 0, errShutdown
	}

	return c.conn.(netTCPConn).ReadFrom(r)
}

func (c *Conn) WriteTo(w io.Writer) (int64, error) {
	if err := c.ConfirmHandshake(); err != nil {
		return 0, err
	}

	c.in.Lock()
	defer c.in.Unlock()

	if !c.in.usingKernel() {
		return c.writeToLocked(w)
	}

	var W io.Writer = w
	var remain int64 = math.MaxInt64

	lw, ok := w.(*libio.LimitedWriter)
	if ok {
		W = lw.W
		remain = lw.N

		if remain <= 0 {
			return 0, libio.ErrWriteLimitExceeded
		}
	}

	var sysConn syscall.Conn
	switch W := W.(type) {
	case *Conn:
		if !W.KernelTX() {
			return c.writeToLocked(w)
		}
		sysConn = W.conn.(tcpConn)
	case tcpConn:
		sysConn = W
	case *net.UnixConn:
		if laddr := W.LocalAddr(); laddr == nil || laddr.Network() != "unix" {
			return c.writeToLocked(w)
		}
		sysConn = W
	default:
		return c.writeToLocked(w)
	}

	rawConn, err := sysConn.SyscallConn()
	if err != nil {
		return c.writeToLocked(w)
	}

	var written int64
	for {
		if c.input.Len() > 0 {
			if remain <= 0 {
				return written, libio.ErrWriteLimitExceeded
			}

			n, err := c.input.WriteTo(w)
			written += n
			remain -= n

			if err != nil {
				return written, err
			}
		}

		if remain <= 0 {
			return written, libio.ErrWriteLimitExceeded
		}

		if c.in.err != nil {
			if errors.Is(c.in.err, io.EOF) {
				return written, nil
			}
			return written, c.in.err
		}

		// Use splice.Splice directly rather than [io.Copy].
		//
		// [internal/poll.Splice] cannot handle a kernel TLS RX socket correctly:
		//
		//   - It treats an EINVAL from spliceDrain as "splice not supported"
		//     and silently falls back to generic read/write copying, so the
		//     error never reaches our handler. If the EINVAL was caused by a
		//     bad protocol version, that fallback then blocks in recvmsg until
		//     the connection is closed.
		//   - It treats a zero-byte splice as EOF. On a kernel TLS RX socket,
		//     zero may also mean that a zero-length application data record
		//     was consumed, so treating it as EOF would truncate the stream.
		//
		// Calling splice.Splice ourselves lets us handle control messages,
		// handshake records and protocol errors explicitly. A zero-byte result
		// is disambiguated by readRecord: recvmsg reports a real EOF as zero
		// bytes without a TLS control message.
		//
		// splice.Splice moves data from the kernel TLS socket to the
		// destination connection without copying through user space.
		n, err := splice.Splice(rawConn, c.rawConn, remain)
		written += n
		remain -= n
		if lw != nil {
			lw.N -= n
		}

		switch {
		case errors.Is(err, unix.EINVAL):
			// splice on a kernel TLS RX socket can return EINVAL either
			// because a control message is required (cmsg required) or
			// because of an unrecoverable protocol error (e.g. incorrect record version)
			// when no data is pending (EAGAIN).
			//
			// Record the error so that readKernelRecord's recvmsg callback can
			// surface it if it sees EAGAIN, then fall through to the EIO path to
			// consume any pending record or handshake data.
			//
			// In the cmsg-required case, readRecord will not return
			// EAGAIN, because the staging buffer must contain data for
			// the cmsg-required condition to be raised.
			c.platform.spliceError = unix.EINVAL
			fallthrough
		case n == 0 && err == nil:
			// A zero-byte splice with no error is ambiguous on a kernel TLS
			// RX socket: it is either a real [io.EOF] (FIN) or a zero-length
			// application data record that splice has just consumed.
			//
			// splice cannot tell them apart, so fall through to readRecord.
			// On a real [io.EOF], recvmsg returns zero bytes without a TLS control
			// message, and readRecord reports io.EOF. After an empty record,
			// readRecord simply reads the next one.
			fallthrough
		case errors.Is(err, unix.EIO):
			// splice on a kernel TLS RX socket MAY return EIO when a
			// handshake or post-handshake record is pending. Such records
			// must be processed in user space before retrying splice.
			err := c.readRecord()
			switch {
			case err == nil:
			case errors.Is(err, io.EOF):
				return written, nil
			default:
				return written, err
			}
			for c.hand.Len() > 0 {
				if err := c.handlePostHandshakeMessage(); err != nil {
					return written, err
				}
			}
		case errors.Is(err, unix.EMSGSIZE):
			return written, c.in.setErrorLocked(c.sendAlert(alertRecordOverflow))
		case errors.Is(err, unix.EBADMSG):
			return written, c.in.setErrorLocked(c.sendAlert(alertBadRecordMAC))
		case err == nil:
			// splice succeeded, continue the loop to drain more data
			continue
		default:
			// The read deadline MAY exceeded.
			//
			// If write deadline exceeded, the data has already been drained into the pipe.
			// In this case, it is marked as a permanent error.
			if e, ok := err.(*net.OpError); ok && e.Op == "raw-read" && e.Temporary() {
				return written, err
			}

			c.sendAlert(alertInternalError)
			return written, c.in.setErrorLocked(err)
		}
	}
}

//go:linkname recvmsg golang.org/x/sys/unix.recvmsg
func recvmsg(fd int, msg *unix.Msghdr, flags int) (n int, err error)

//go:linkname sendmsg golang.org/x/sys/unix.sendmsg
func sendmsg(fd int, msg *unix.Msghdr, flags int) (n int, err error)
