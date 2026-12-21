// Copyright 2024 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"unsafe"

	"gitlab.com/go-extension/tls/internal/unix"
)

func (hc *halfConn) buildKernel(cipherSuite uint16) []byte {
	var info unix.TLS_ENABLE
	switch cipherSuite {
	case
		TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384,
		TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		TLS_RSA_WITH_AES_128_GCM_SHA256, TLS_RSA_WITH_AES_256_GCM_SHA384:

		info.CipherAlgorithm = unix.CRYPTO_AES_NIST_GCM_16
		info.CipherKeyLen = int32(len(hc.key))
		info.CipherKey = uintptr(unsafe.Pointer(&hc.key[0]))
		info.IVLen = int32(len(hc.iv))
		info.IV = uintptr(unsafe.Pointer(&hc.iv[0]))

	case
		TLS_CHACHA20_POLY1305_SHA256,
		TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:

		if !kernel.TLS_CHACHA20_POLY1305 {
			return nil
		}

		info.CipherAlgorithm = unix.CRYPTO_CHACHA20_POLY1305
		info.CipherKeyLen = int32(len(hc.key))
		info.CipherKey = uintptr(unsafe.Pointer(&hc.key[0]))
		info.IVLen = int32(len(hc.iv))
		info.IV = uintptr(unsafe.Pointer(&hc.iv[0]))

	case
		TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
		TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
		TLS_RSA_WITH_AES_128_CBC_SHA, TLS_RSA_WITH_AES_256_CBC_SHA:

		if !kernel.TLS_CBC {
			return nil
		}

		info.CipherAlgorithm = unix.CRYPTO_AES_CBC
		info.AuthAlgorithm = unix.CRYPTO_SHA1_HMAC
		info.CipherKeyLen = int32(len(hc.key))
		info.CipherKey = uintptr(unsafe.Pointer(&hc.key[0]))
		info.IVLen = int32(len(hc.iv))
		info.IV = uintptr(unsafe.Pointer(&hc.iv[0]))
		info.AuthKeyLen = int32(len(hc.mac))
		info.AuthKey = uintptr(unsafe.Pointer(&hc.mac[0]))

	case
		TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
		TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
		TLS_RSA_WITH_AES_128_CBC_SHA256:

		if !kernel.TLS_CBC {
			return nil
		}

		info.CipherAlgorithm = unix.CRYPTO_AES_CBC
		info.AuthAlgorithm = unix.CRYPTO_SHA2_256_HMAC
		info.CipherKeyLen = int32(len(hc.key))
		info.CipherKey = uintptr(unsafe.Pointer(&hc.key[0]))
		info.IVLen = int32(len(hc.iv))
		info.IV = uintptr(unsafe.Pointer(&hc.iv[0]))
		info.AuthKeyLen = int32(len(hc.mac))
		info.AuthKey = uintptr(unsafe.Pointer(&hc.mac[0]))

	case
		TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384:

		if !kernel.TLS_CBC {
			return nil
		}

		info.CipherAlgorithm = unix.CRYPTO_AES_CBC
		info.AuthAlgorithm = unix.CRYPTO_SHA2_384_HMAC
		info.CipherKeyLen = int32(len(hc.key))
		info.CipherKey = uintptr(unsafe.Pointer(&hc.key[0]))
		info.IVLen = int32(len(hc.iv))
		info.IV = uintptr(unsafe.Pointer(&hc.iv[0]))
		info.AuthKeyLen = int32(len(hc.mac))
		info.AuthKey = uintptr(unsafe.Pointer(&hc.mac[0]))

	default:
		return nil
	}

	info.VMajor = uint8(hc.version >> 8)
	info.VMinor = uint8(hc.version)
	copy(info.Seq[:], hc.seq[:])
	return unsafe.Slice((*byte)(unsafe.Pointer(&info)), unix.SizeofTLSEnable)
}

func (c *Conn) buildKernelRX() []byte {
	if c.in.etm {
		return nil
	}

	if _, ok := c.in.cipher.(cbcMode); ok && !kernel.TLS_CBC_RX {
		return nil
	}

	switch c.vers {
	case VersionTLS11, VersionTLS12:
		if c.in.limit != maxPlaintext {
			return nil
		}

	case VersionTLS13:
		if !kernel.TLS_1_3_RX {
			return nil
		}

		if c.in.limit != maxPlaintextTLS13 {
			return nil
		}
	default:
		return nil
	}

	return c.in.buildKernel(c.cipherSuite)
}

func (c *Conn) buildKernelTX() []byte {
	if c.out.etm {
		return nil
	}

	switch c.vers {
	case VersionTLS10, VersionTLS11, VersionTLS12:
		if c.out.limit != maxPlaintext {
			return nil
		}

	case VersionTLS13:
		if c.out.limit != maxPlaintextTLS13 {
			return nil
		}

	default:
		return nil
	}

	return c.out.buildKernel(c.cipherSuite)
}
