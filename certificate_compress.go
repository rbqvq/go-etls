// Copyright 2023 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"bytes"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"math/bits"

	"github.com/klauspost/compress/zstd"
	"github.com/molecule-man/go-brrr"
)

func zstdWindowSize(size int) int {
	if size <= zstd.MinWindowSize {
		return zstd.MinWindowSize
	}
	if size > zstd.MaxWindowSize {
		return zstd.MaxWindowSize
	}
	return 1 << bits.Len(uint(size-1))
}

func (m *certificateMsgTLS13) compress(algorithm CertificateCompressionAlgorithm) (*compressedCertificateMsg, error) {
	certMsg, err := m.marshal()
	if err != nil {
		return nil, err
	}
	certMsg = certMsg[4:]

	compressed := bytes.NewBuffer(nil)
	var compresser io.WriteCloser
	switch algorithm {
	case Brotli:
		w, err := brrr.NewWriter(compressed, 6)
		if err != nil {
			return nil, fmt.Errorf("tls: failed to create brotli writer: %w", err)
		}
		compresser = w

	case Zlib:
		w, err := zlib.NewWriterLevel(compressed, zlib.DefaultCompression)
		if err != nil {
			return nil, fmt.Errorf("tls: failed to create zlib writer: %w", err)
		}
		compresser = w

	case Zstd:
		w, err := zstd.NewWriter(compressed, zstd.WithEncoderConcurrency(1), zstd.WithWindowSize(zstdWindowSize(len(certMsg))))
		if err != nil {
			return nil, fmt.Errorf("tls: failed to create zstd writer: %w", err)
		}
		compresser = w

	default:
		return nil, errors.New("tls: CertificateCompressionPreferences includes unsupported compression algorithm")
	}

	compresser.Write(certMsg)
	compresser.Close()

	return &compressedCertificateMsg{
		algorithm:                    algorithm,
		uncompressedLength:           uint32(len(certMsg)),
		compressedCertificateMessage: compressed.Bytes(),
	}, nil
}

func decompressCertificate(r io.Reader, p []byte) error {
	_, err := io.ReadFull(r, p)
	if err != nil {
		return fmt.Errorf("tls: failed to read from reader: %w", err)
	}

	var tmp [1]byte
	n, err := r.Read(tmp[:])
	if n > 0 || err != io.EOF {
		return fmt.Errorf("tls: decompressed certificate message longer than %d bytes", len(p))
	}
	return nil
}

func (m *compressedCertificateMsg) decompress() (*certificateMsgTLS13, error) {
	if m.uncompressedLength+4 > maxHandshakeCertificateMsg {
		return nil, fmt.Errorf("tls: uncompressed certificate message of length %d bytes exceeds maximum of %d bytes", m.uncompressedLength, maxHandshakeCertificateMsg)
	}

	rawMsg := make([]byte, m.uncompressedLength+4) // +4 for message type and uint24 length field
	rawMsg[0] = typeCertificate
	rawMsg[1] = uint8(m.uncompressedLength >> 16)
	rawMsg[2] = uint8(m.uncompressedLength >> 8)
	rawMsg[3] = uint8(m.uncompressedLength)

	switch m.algorithm {
	case Brotli:
		r := brrr.NewReader(bytes.NewReader(m.compressedCertificateMessage))
		defer r.Close()

		if err := decompressCertificate(r, rawMsg[4:]); err != nil {
			return nil, err
		}
	case Zlib:
		r, err := zlib.NewReader(bytes.NewReader(m.compressedCertificateMessage))
		if err != nil {
			return nil, fmt.Errorf("tls: failed to open zlib reader: %w", err)
		}
		defer r.Close()

		if err := decompressCertificate(r, rawMsg[4:]); err != nil {
			return nil, err
		}
	case Zstd:
		// Decompress to a buffer of uncompressedLength in one shot like OpenSSL.
		//
		// The streaming decoder allocates the window size declared by the peer,
		// which can be much larger than the message.
		rc, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecodeAllCapLimit(true))
		if err != nil {
			return nil, fmt.Errorf("tls: failed to open zstd reader: %w", err)
		}
		defer rc.Close()

		data, err := rc.DecodeAll(m.compressedCertificateMessage, rawMsg[4:4])
		if err != nil {
			return nil, fmt.Errorf("tls: failed to decompress certificate message: %w", err)
		}
		if len(data) != int(m.uncompressedLength) {
			return nil, fmt.Errorf("tls: decompressed certificate message length %d does not match expected length %d", len(data), m.uncompressedLength)
		}
	default:
		return nil, fmt.Errorf("tls: unsupported certificate compression algorithm (%d)", m.algorithm)
	}

	certMsg := new(certificateMsgTLS13)
	if !certMsg.unmarshal(rawMsg) {
		return nil, errors.New("tls: failed to decode decompressed certificate message")
	}
	return certMsg, nil
}
