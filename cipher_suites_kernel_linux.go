// Copyright 2023 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"unsafe"

	"gitlab.com/go-extension/tls/internal/unix"
)

func (hc *halfConn) buildKernel(cipherSuite uint16) []byte {
	switch cipherSuite {
	case
		TLS_AES_128_GCM_SHA256,
		TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		TLS_RSA_WITH_AES_128_GCM_SHA256:

		var info unix.TLS_CRYPTO_INFO_AES_GCM_128
		info.Info.Version = hc.version
		info.Info.CipherType = unix.TLS_CIPHER_AES_GCM_128
		copy(info.Key[:], hc.key)
		switch hc.version {
		case VersionTLS13:
			copy(info.IV[:], hc.iv[4:])
		default:
			copy(info.IV[:], hc.seq[:])
		}
		copy(info.Salt[:], hc.iv[:4])
		copy(info.Seq[:], hc.seq[:])

		return unsafe.Slice((*byte)(unsafe.Pointer(&info)), unsafe.Sizeof(info))

	case
		TLS_AES_256_GCM_SHA384,
		TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		TLS_RSA_WITH_AES_256_GCM_SHA384:

		if !kernel.TLS_AES_256_GCM {
			return nil
		}

		var info unix.TLS_CRYPTO_INFO_AES_GCM_256
		info.Info.Version = hc.version
		info.Info.CipherType = unix.TLS_CIPHER_AES_GCM_256
		copy(info.Key[:], hc.key)
		switch hc.version {
		case VersionTLS13:
			copy(info.IV[:], hc.iv[4:])
		default:
			copy(info.IV[:], hc.seq[:])
		}
		copy(info.Salt[:], hc.iv[:4])
		copy(info.Seq[:], hc.seq[:])

		return unsafe.Slice((*byte)(unsafe.Pointer(&info)), unsafe.Sizeof(info))

	case
		TLS_AES_128_CCM_SHA256,
		TLS_ECDHE_ECDSA_WITH_AES_128_CCM_SHA256,
		TLS_RSA_WITH_AES_128_CCM_SHA256:

		if !kernel.TLS_AES_128_CCM {
			return nil
		}

		var info unix.TLS_CRYPTO_INFO_AES_CCM_128
		info.Info.Version = hc.version
		info.Info.CipherType = unix.TLS_CIPHER_AES_CCM_128
		copy(info.Key[:], hc.key)
		switch hc.version {
		case VersionTLS13:
			copy(info.IV[:], hc.iv[4:])
		default:
			copy(info.IV[:], hc.seq[:])
		}
		copy(info.Salt[:], hc.iv[:4])
		copy(info.Seq[:], hc.seq[:])

		return unsafe.Slice((*byte)(unsafe.Pointer(&info)), unsafe.Sizeof(info))

	case
		TLS_CHACHA20_POLY1305_SHA256,
		TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:

		if !kernel.TLS_CHACHA20_POLY1305 {
			return nil
		}

		var info unix.TLS_CRYPTO_INFO_CHACHA20_POLY1305
		info.Info.Version = hc.version
		info.Info.CipherType = unix.TLS_CIPHER_CHACHA20_POLY1305
		copy(info.Key[:], hc.key)
		copy(info.IV[:], hc.iv)
		copy(info.Seq[:], hc.seq[:])

		return unsafe.Slice((*byte)(unsafe.Pointer(&info)), unsafe.Sizeof(info))

	case TLS_SM4_GCM_SM3:
		if !kernel.TLS_SM4 {
			return nil
		}

		var info unix.TLS_CRYPTO_INFO_SM4_GCM
		info.Info.Version = hc.version
		info.Info.CipherType = unix.TLS_CIPHER_SM4_GCM
		copy(info.Key[:], hc.key)
		copy(info.IV[:], hc.iv[4:])
		copy(info.Salt[:], hc.iv[:4])
		copy(info.Seq[:], hc.seq[:])

		return unsafe.Slice((*byte)(unsafe.Pointer(&info)), unsafe.Sizeof(info))

	case TLS_SM4_CCM_SM3:
		if !kernel.TLS_SM4 {
			return nil
		}

		var info unix.TLS_CRYPTO_INFO_SM4_CCM
		info.Info.Version = hc.version
		info.Info.CipherType = unix.TLS_CIPHER_SM4_CCM
		copy(info.Key[:], hc.key)
		copy(info.IV[:], hc.iv[4:])
		copy(info.Salt[:], hc.iv[:4])
		copy(info.Seq[:], hc.seq[:])

		return unsafe.Slice((*byte)(unsafe.Pointer(&info)), unsafe.Sizeof(info))

	case
		TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256,
		TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256,
		TLS_RSA_WITH_ARIA_128_GCM_SHA256:

		if !kernel.TLS_ARIA_GCM {
			return nil
		}

		var info unix.TLS_CRYPTO_INFO_ARIA_GCM_128
		info.Info.Version = hc.version
		info.Info.CipherType = unix.TLS_CIPHER_ARIA_GCM_128
		copy(info.Key[:], hc.key)
		copy(info.IV[:], hc.seq[:])
		copy(info.Salt[:], hc.iv[:4])
		copy(info.Seq[:], hc.seq[:])

		return unsafe.Slice((*byte)(unsafe.Pointer(&info)), unsafe.Sizeof(info))

	case
		TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384,
		TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384,
		TLS_RSA_WITH_ARIA_256_GCM_SHA384:

		if !kernel.TLS_ARIA_GCM {
			return nil
		}

		var info unix.TLS_CRYPTO_INFO_ARIA_GCM_256
		info.Info.Version = hc.version
		info.Info.CipherType = unix.TLS_CIPHER_ARIA_GCM_256
		copy(info.Key[:], hc.key)
		copy(info.IV[:], hc.seq[:])
		copy(info.Salt[:], hc.iv[:4])
		copy(info.Seq[:], hc.seq[:])

		return unsafe.Slice((*byte)(unsafe.Pointer(&info)), unsafe.Sizeof(info))
	default:
		return nil
	}
}

func (c *Conn) buildKernelRX() []byte {
	switch c.vers {
	case VersionTLS12:
		if !kernel.TLS_RX {
			return nil
		}

		if c.in.limit != maxPlaintext && !kernel.TLS_TX_MAX_PAYLOAD {
			return nil
		}

	case VersionTLS13:
		if !kernel.TLS_1_3_RX {
			return nil
		}

		if c.in.limit != maxPlaintextTLS13 && !kernel.TLS_TX_MAX_PAYLOAD {
			return nil
		}
	default:
		return nil
	}

	return c.in.buildKernel(c.cipherSuite)
}

func (c *Conn) buildKernelTX() []byte {
	switch c.vers {
	case VersionTLS12:
		if c.out.limit != maxPlaintext && !kernel.TLS_TX_MAX_PAYLOAD {
			return nil
		}

	case VersionTLS13:
		if !kernel.TLS_1_3_TX {
			return nil
		}

		if c.out.limit != maxPlaintextTLS13 && !kernel.TLS_TX_MAX_PAYLOAD {
			return nil
		}
	default:
		return nil
	}

	return c.out.buildKernel(c.cipherSuite)
}
