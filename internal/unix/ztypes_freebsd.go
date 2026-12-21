package unix

import "unsafe"

const (
	TCP_TXTLS_ENABLE = 39 /* TLS framing and encryption for transmit */
	TCP_TXTLS_MODE   = 40 /* Transmit TLS mode */
	TCP_RXTLS_ENABLE = 41 /* TLS framing and encryption for receive */
	TCP_RXTLS_MODE   = 42 /* Receive TLS mode */
)

const (
	TCP_TLS_MODE_NONE  = 0
	TCP_TLS_MODE_SW    = 1
	TCP_TLS_MODE_IFNET = 2
	TCP_TLS_MODE_TOE   = 3
)

const (
	TLS_SET_RECORD_TYPE = 1
	TLS_GET_RECORD_TYPE = 2
)

const (
	CRYPTO_AES_CBC           = 11 /* 128 bit blocksize -- the same as above */
	CRYPTO_AES_NIST_GCM_16   = 25 /* 16 byte ICV */
	CRYPTO_CHACHA20_POLY1305 = 41 /* combined AEAD cipher per RFC 8439 */
)

const (
	CRYPTO_SHA1_HMAC     = 7
	CRYPTO_SHA2_256_HMAC = 18
	CRYPTO_SHA2_384_HMAC = 19
)

// tls_enable
type TLS_ENABLE struct {
	CipherKey       uintptr // const uint8_t *cipher_key
	IV              uintptr // const uint8_t *iv
	AuthKey         uintptr // const uint8_t *auth_key
	CipherAlgorithm int32   // int cipher_algorithm (e.g., CRYPTO_AES_CBC)
	CipherKeyLen    int32   // int cipher_key_len
	IVLen           int32   // int iv_len
	AuthAlgorithm   int32   // int auth_algorithm (e.g., CRYPTO_SHA2_256_HMAC)
	AuthKeyLen      int32   // int auth_key_len
	Flags           int32   // int flags
	VMajor          uint8   // uint8_t tls_vmajor
	VMinor          uint8   // uint8_t tls_vminor
	Seq             [8]byte // uint8_t rec_seq[8]
}

const SizeofTLSEnable = int(unsafe.Sizeof(TLS_ENABLE{}))

type TLS_GET_RECORD struct {
	Type   uint8  // uint8_t  tls_type;
	VMajor uint8  // uint8_t  tls_vmajor;
	VMinor uint8  // uint8_t  tls_vminor;
	Length uint16 // uint16_t tls_length;
}

const SizeofTLSGetRecord = int(unsafe.Sizeof(TLS_GET_RECORD{}))
